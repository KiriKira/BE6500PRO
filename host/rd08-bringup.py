#!/usr/bin/env python3
"""Host-side staged kexec bring-up orchestrator for Xiaomi BE6500 Pro (RD08).

Provides zero-dependency pure-Python SSHv2 transport (using `cryptography` when
available, with automatic re-exec into `/opt/hermes/.venv/bin/python3` if needed)
and strict separation between offline fetch, non-destructive staging, preflight
checks, detached single kexec boot with automatic polling/post-mortem capture,
and Linux 6.18 verification.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import os
import pathlib
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import time
from typing import Dict, List, Optional, Tuple

DEFAULT_HOST = "192.168.31.1"
DEFAULT_PORT = 22
DEFAULT_USER = "root"
DEFAULT_REPO = "KiriKira/BE6500PRO"
DEFAULT_ARTIFACT = "rd08-openwrt-6.18-bundle"
REMOTE_BOOT_DIR = "/data/other/openwrt-boot"

REQUIRED_BUNDLE_FILES = [
    "abi_test.ko",
    "rd08_kexec.ko",
    "rd08-kexec-load",
    "ramoops-dump",
    "kexec-safe-boot.sh",
    "seed-stock-config.sh",
    "Image.gz",
    "rd08.dtb",
]
EXECUTABLE_BUNDLE_FILES = {"rd08-kexec-load", "ramoops-dump", "kexec-safe-boot.sh", "seed-stock-config.sh"}


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            blk = f.read(1024 * 1024)
            if not blk:
                break
            h.update(blk)
    return h.hexdigest()


def ensure_cryptography_or_reexec() -> None:
    try:
        import cryptography  # noqa: F401
        return
    except ImportError:
        venv_py = pathlib.Path("/opt/hermes/.venv/bin/python3")
        if venv_py.is_file() and pathlib.Path(sys.executable).resolve() != venv_py.resolve():
            os.execv(str(venv_py), [str(venv_py)] + sys.argv)
        raise SystemExit(
            "ERROR: Python `cryptography` package not found. Install it or run with --use-system-ssh."
        )


def find_gh_cmd() -> Tuple[str, Dict[str, str]]:
    env = os.environ.copy()
    if pathlib.Path("/opt/data/bin/gh").is_file():
        gh_bin = "/opt/data/bin/gh"
        if pathlib.Path("/opt/data/home/.config/gh").is_dir():
            env.setdefault("GH_CONFIG_DIR", "/opt/data/home/.config/gh")
    else:
        found = shutil.which("gh")
        if not found:
            raise SystemExit("ERROR: `gh` CLI not found in /opt/data/bin/gh or PATH")
        gh_bin = found
    env.setdefault("XDG_CACHE_HOME", "/tmp")
    return gh_bin, env


def validate_bundle_dir(bundle_dir: pathlib.Path) -> Dict[str, Tuple[int, str]]:
    if not bundle_dir.is_dir():
        raise ValueError(f"Bundle directory does not exist: {bundle_dir}")
    # Handle tarball extracted with top-level openwrt-boot/ subdirectory
    if (bundle_dir / "openwrt-boot").is_dir() and not (bundle_dir / "Image.gz").is_file():
        bundle_dir = bundle_dir / "openwrt-boot"
    manifest: Dict[str, Tuple[int, str]] = {}
    missing: List[str] = []
    empty: List[str] = []
    for name in REQUIRED_BUNDLE_FILES:
        p = bundle_dir / name
        if not p.is_file():
            missing.append(name)
            continue
        sz = p.stat().st_size
        if sz <= 0:
            empty.append(name)
            continue
        manifest[name] = (sz, sha256_file(p))
    if missing:
        raise ValueError(f"Bundle {bundle_dir} missing required files: {', '.join(missing)}")
    if empty:
        raise ValueError(f"Bundle {bundle_dir} has zero-byte files: {', '.join(empty)}")
    return manifest


def safe_extractall(tf: tarfile.TarFile, dest: pathlib.Path) -> None:
    """Extract a tarball guarding against path traversal / symlink escapes.

    Uses the 'data' filter on Python 3.12+ (rejects absolute paths, '..',
    device nodes and unsafe links). On older runtimes it falls back to a manual
    containment check so a malicious bundle cannot write outside *dest*.
    """
    dest = dest.resolve()
    try:
        tf.extractall(dest, filter="data")  # type: ignore[call-arg]
        return
    except TypeError:
        pass  # Python < 3.12: no filter kwarg
    base = str(dest)
    for member in tf.getmembers():
        target = (dest / member.name).resolve()
        if os.path.commonpath([base, str(target)]) != base:
            raise SystemExit(f"ERROR: refusing unsafe tar member path: {member.name!r}")
        if member.issym() or member.islnk():
            link = (dest / member.name).parent.joinpath(member.linkname).resolve()
            if os.path.commonpath([base, str(link)]) != base:
                raise SystemExit(f"ERROR: refusing unsafe tar link: {member.name!r} -> {member.linkname!r}")
    tf.extractall(dest)


def resolve_bundle_source(src: pathlib.Path, work_tmp: pathlib.Path) -> pathlib.Path:
    if src.is_file() and (src.name.endswith(".tar.gz") or src.name.endswith(".tgz")):
        ext_dir = work_tmp / "extracted"
        ext_dir.mkdir(parents=True, exist_ok=True)
        with tarfile.open(src, "r:gz") as tf:
            safe_extractall(tf, ext_dir)
        src = ext_dir
    if (src / "openwrt-boot").is_dir() and not (src / "Image.gz").is_file():
        return src / "openwrt-boot"
    return src


class HostKeyError(RuntimeError):
    """The SSH server's host key is unknown, changed, or its signature is invalid."""

    def __init__(self, msg: str, fingerprint: str = "") -> None:
        super().__init__(msg)
        self.fingerprint = fingerprint


class SSHTransportError(RuntimeError):
    """Transient SSH connection or protocol error (distinct from remote command exit codes)."""


def ssh_fingerprint(key_blob: bytes) -> str:
    """OpenSSH-style SHA256 fingerprint of a public host key blob (K_S)."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(key_blob).digest()).decode("ascii").rstrip("=")


def _ssh_read_str(buf: bytes, pos: int) -> Tuple[bytes, int]:
    if pos + 4 > len(buf):
        raise ValueError("truncated SSH string")
    n = struct.unpack(">I", buf[pos : pos + 4])[0]
    pos += 4
    if pos + n > len(buf):
        raise ValueError("truncated SSH string")
    return buf[pos : pos + n], pos + n


def parse_kexinit_namelists(payload: bytes) -> List[List[str]]:
    """The 10 name-lists of an SSH_MSG_KEXINIT payload (after msg byte + 16-byte cookie)."""
    pos = 17
    lists: List[List[str]] = []
    for _ in range(10):
        raw, pos = _ssh_read_str(payload, pos)
        lists.append(raw.decode("ascii", "replace").split(",") if raw else [])
    return lists


def ssh_negotiate(client: List[str], server: List[str], what: str) -> str:
    for alg in client:
        if alg in server:
            return alg
    raise RuntimeError(f"SSH: no common {what} algorithm (server offers: {','.join(server) or 'none'})")


def verify_host_signature(ks: bytes, sig_blob: bytes, h: bytes, hostkey_alg: str) -> str:
    """Verify the server's signature over the exchange hash H with its host key K_S.

    Without this a man-in-the-middle can complete the key exchange and harvest the
    root password. Returns the host key type ("ssh-ed25519" / "ssh-rsa").
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

    ktype_b, kpos = _ssh_read_str(ks, 0)
    salg_b, spos = _ssh_read_str(sig_blob, 0)
    sig, _ = _ssh_read_str(sig_blob, spos)
    ktype = ktype_b.decode("ascii", "replace")
    salg = salg_b.decode("ascii", "replace")
    if salg != hostkey_alg:
        raise HostKeyError(f"SSH server signed with {salg} but {hostkey_alg} was negotiated")
    try:
        if ktype == "ssh-ed25519" and salg == "ssh-ed25519":
            pk, _ = _ssh_read_str(ks, kpos)
            ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, h)
        elif ktype == "ssh-rsa" and salg in ("rsa-sha2-256", "ssh-rsa"):
            e, kpos = _ssh_read_str(ks, kpos)
            n, _ = _ssh_read_str(ks, kpos)
            pub = rsa.RSAPublicNumbers(int.from_bytes(e, "big"), int.from_bytes(n, "big")).public_key()
            if pub.key_size < 1024:
                raise HostKeyError(f"SSH RSA host key too small ({pub.key_size} bits)")
            klen = (pub.key_size + 7) // 8
            if len(sig) < klen:  # like OpenSSH: tolerate a signature with leading zeros stripped
                sig = b"\x00" * (klen - len(sig)) + sig
            digest = hashes.SHA256() if salg == "rsa-sha2-256" else hashes.SHA1()
            pub.verify(sig, h, padding.PKCS1v15(), digest)
        else:
            raise HostKeyError(f"unsupported SSH host key {ktype} / signature {salg}")
    except InvalidSignature:
        raise HostKeyError("SSH host key signature over the key exchange is INVALID (possible man-in-the-middle)")
    return ktype


def default_known_hosts() -> pathlib.Path:
    env = os.environ.get("RD08_KNOWN_HOSTS")
    if env:
        return pathlib.Path(env)
    return pathlib.Path.home() / ".config" / "rd08-bringup" / "known_hosts"


class HostKeyStore:
    """Host key store for the pure-Python client.

    Several keys per address are expected here: stock MiWiFi and the kexec'd
    OpenWrt 6.18 answer on the same IP with different dropbear keys. First
    contact with an address is trust-on-first-use; after that an unknown key is
    refused unless --accept-new-host-key is given. --host-key pins override the
    file entirely.
    """

    def __init__(self, path: Optional[pathlib.Path], pins: Optional[List[str]] = None, accept_new: bool = False) -> None:
        self.path = path
        self.pins = [p.strip() for p in (pins or []) if p.strip()]
        self.accept_new = accept_new

    def _load(self) -> Dict[str, List[str]]:
        known: Dict[str, List[str]] = {}
        if self.path is None or not self.path.is_file():
            return known
        for line in self.path.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 2 and not parts[0].startswith("#"):
                known.setdefault(parts[0], []).append(parts[1])
        return known

    def _add(self, hostport: str, fp: str, ktype: str) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(f"{hostport} {fp} {ktype}\n")

    def check(self, host: str, port: int, fp: str, ktype: str) -> None:
        hostport = f"{host}:{port}"
        if self.pins:
            if fp in self.pins:
                return
            raise HostKeyError(
                f"SSH host key {ktype} {fp} for {hostport} is not one of the --host-key pins", fp)
        known = self._load().get(hostport, [])
        if fp in known:
            return
        if not known or self.accept_new:
            self._add(hostport, fp, ktype)
            what = "first contact (trust on first use)" if not known else "NEW key accepted (--accept-new-host-key)"
            print(f"==> SSH {what}: {hostport} {ktype} {fp} -> {self.path}", file=sys.stderr)
            return
        raise HostKeyError(
            f"UNKNOWN SSH host key for {hostport}: {ktype} {fp} (known: {', '.join(known)}).\n"
            "    Refusing to send the password. If this is the first SSH login to a freshly booted\n"
            "    OpenWrt 6.18 (it has its own dropbear key), compare the fingerprint on the router\n"
            "    console (dropbearkey -y -f /etc/dropbear/dropbear_ed25519_host_key) and re-run\n"
            "    with --accept-new-host-key. Otherwise treat it as a man-in-the-middle.",
            fp,
        )


class PureSSHv2Client:
    """Minimal RFC 4253/4252/4254 SSHv2 client with channel window flow control."""

    CLIENT_KEX = ["curve25519-sha256", "curve25519-sha256@libssh.org"]
    CLIENT_HOSTKEY = ["ssh-ed25519", "rsa-sha2-256", "ssh-rsa"]

    def __init__(self, host: str, port: int, user: str, password: str, timeout: float = 15.0,
                 host_keys: Optional[HostKeyStore] = None) -> None:
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.timeout = timeout
        self.host_keys = host_keys if host_keys is not None else HostKeyStore(default_known_hosts())
        self.host_fingerprint = ""
        self.sock: Optional[socket.socket] = None
        self.in_seq = 0
        self.out_seq = 0
        self.enc = None
        self.dec = None
        self.mac_in: Optional[bytes] = None
        self.mac_out: Optional[bytes] = None
        self.next_chan_id = 0

    def __enter__(self) -> "PureSSHv2Client":
        self.connect()
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    @staticmethod
    def _pack_str(b: bytes) -> bytes:
        return struct.pack(">I", len(b)) + b

    def _recvn(self, n: int) -> bytes:
        assert self.sock is not None
        out = bytearray()
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise EOFError("SSH socket closed unexpectedly")
            out.extend(chunk)
        return bytes(out)

    def _send_pkt(self, payload: bytes) -> None:
        assert self.sock is not None
        bs = 16 if self.enc else 8
        pad = bs - ((len(payload) + 5) % bs)
        if pad < 4:
            pad += bs
        raw = struct.pack(">IB", len(payload) + pad + 1, pad) + payload + os.urandom(pad)
        mac = (
            hmac.new(self.mac_out, struct.pack(">I", self.out_seq) + raw, hashlib.sha256).digest()
            if self.mac_out is not None
            else b""
        )
        ct = self.enc.update(raw) if self.enc is not None else raw
        self.sock.sendall(ct + mac)
        self.out_seq += 1

    def _recv_pkt(self) -> bytes:
        bs = 16 if self.dec else 8
        first = self._recvn(bs)
        if self.dec is not None:
            first = self.dec.update(first)
        plen = struct.unpack(">I", first[:4])[0]
        rest = self._recvn(plen + 4 - bs)
        if self.dec is not None:
            rest = self.dec.update(rest)
        raw = first + rest
        if self.mac_in is not None:
            mac = self._recvn(32)
            expected = hmac.new(self.mac_in, struct.pack(">I", self.in_seq) + raw, hashlib.sha256).digest()
            if not hmac.compare_digest(mac, expected):
                raise RuntimeError("SSH MAC verification failed")
        self.in_seq += 1
        pad = raw[4]
        return raw[5 : 4 + plen - pad]

    def connect(self) -> None:
        ensure_cryptography_or_reexec()
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import x25519
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        try:
            self._connect_handshake()
        except Exception:
            self.close()
            raise

    def _connect_handshake(self) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import x25519
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        assert self.sock is not None
        self.sock.settimeout(self.timeout)

        def rline() -> bytes:
            buf = b""
            while not buf.endswith(b"\n"):
                buf += self._recvn(1)
            return buf.rstrip(b"\r\n")

        cv = b"SSH-2.0-RD08Bringup"
        self.sock.sendall(cv + b"\r\n")
        sv = rline()
        while not sv.startswith(b"SSH-"):
            sv = rline()

        cki = (
            b"\x14"
            + os.urandom(16)
            + self._pack_str(",".join(self.CLIENT_KEX).encode())
            + self._pack_str(",".join(self.CLIENT_HOSTKEY).encode())
            + self._pack_str(b"aes128-ctr")
            + self._pack_str(b"aes128-ctr")
            + self._pack_str(b"hmac-sha2-256")
            + self._pack_str(b"hmac-sha2-256")
            + self._pack_str(b"none")
            + self._pack_str(b"none")
            + self._pack_str(b"")
            + self._pack_str(b"")
            + b"\x00"
            + struct.pack(">I", 0)
        )
        self._send_pkt(cki)
        ski = self._recv_pkt()
        while ski[0] != 20:
            ski = self._recv_pkt()
        srv = parse_kexinit_namelists(ski)
        ssh_negotiate(self.CLIENT_KEX, srv[0], "key exchange")
        hostkey_alg = ssh_negotiate(self.CLIENT_HOSTKEY, srv[1], "host key")
        ssh_negotiate(["aes128-ctr"], srv[2], "cipher")
        ssh_negotiate(["aes128-ctr"], srv[3], "cipher")
        ssh_negotiate(["hmac-sha2-256"], srv[4], "MAC")
        ssh_negotiate(["hmac-sha2-256"], srv[5], "MAC")

        priv = x25519.X25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self._send_pkt(b"\x1e" + self._pack_str(pub))
        rep = self._recv_pkt()
        while rep[0] != 31:
            rep = self._recv_pkt()

        ks, pos = _ssh_read_str(rep, 1)
        qs, pos = _ssh_read_str(rep, pos)
        sig_blob, pos = _ssh_read_str(rep, pos)

        shared = priv.exchange(x25519.X25519PublicKey.from_public_bytes(qs))
        k_mp = shared.lstrip(b"\x00")
        if k_mp[0] & 0x80:
            k_mp = b"\x00" + k_mp
        k_mp = self._pack_str(k_mp)
        h = hashlib.sha256(
            self._pack_str(cv)
            + self._pack_str(sv)
            + self._pack_str(cki)
            + self._pack_str(ski)
            + self._pack_str(ks)
            + self._pack_str(pub)
            + self._pack_str(qs)
            + k_mp
        ).digest()

        # Authenticate the server BEFORE anything secret is sent: the host key must
        # have signed this exchange hash, and must be a key we know for this address.
        ktype = verify_host_signature(ks, sig_blob, h, hostkey_alg)
        self.host_fingerprint = ssh_fingerprint(ks)
        self.host_keys.check(self.host, self.port, self.host_fingerprint, ktype)

        self._send_pkt(b"\x15")
        while self._recv_pkt()[0] != 21:
            pass

        def dk(ch: bytes, n: int) -> bytes:
            d = hashlib.sha256(k_mp + h + ch + h).digest()
            while len(d) < n:
                d += hashlib.sha256(k_mp + h + d).digest()
            return d[:n]

        self.enc = Cipher(algorithms.AES(dk(b"C", 16)), modes.CTR(dk(b"A", 16))).encryptor()
        self.dec = Cipher(algorithms.AES(dk(b"D", 16)), modes.CTR(dk(b"B", 16))).decryptor()
        self.mac_out = dk(b"E", 32)
        self.mac_in = dk(b"F", 32)

        self._send_pkt(b"\x05" + self._pack_str(b"ssh-userauth"))
        while self._recv_pkt()[0] != 6:
            pass

        self._send_pkt(
            b"\x32"
            + self._pack_str(self.user.encode())
            + self._pack_str(b"ssh-connection")
            + self._pack_str(b"password")
            + b"\x00"
            + self._pack_str(self.password.encode())
        )
        while True:
            p = self._recv_pkt()
            if p[0] == 52:
                break
            if p[0] == 51:
                raise RuntimeError("SSH password authentication failed")

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def exec_cmd(self, cmd: str, stdin_bytes: Optional[bytes] = None, timeout: float = 120.0) -> Tuple[int, str, str]:
        assert self.sock is not None
        self.sock.settimeout(timeout)
        local_id = self.next_chan_id
        self.next_chan_id += 1
        local_init_win = 2 * 1024 * 1024

        self._send_pkt(
            b"\x5a"
            + self._pack_str(b"session")
            + struct.pack(">III", local_id, local_init_win, 32768)
        )

        peer_chan = -1
        peer_win = 0
        peer_maxpkt = 16384
        while True:
            p = self._recv_pkt()
            if p[0] == 91:
                peer_chan, peer_win, peer_maxpkt = struct.unpack(">III", p[5:17])
                break
            if p[0] == 92:
                raise RuntimeError("SSH channel open failed")

        self._send_pkt(
            b"\x62"
            + struct.pack(">I", peer_chan)
            + self._pack_str(b"exec")
            + b"\x01"
            + self._pack_str(cmd.encode("utf-8"))
        )

        stdout_buf = bytearray()
        stderr_buf = bytearray()
        exit_code: Optional[int] = None
        local_win_left = local_init_win
        exec_accepted = False
        stdin_off = 0
        eof_sent = False
        data_mv = memoryview(stdin_bytes) if stdin_bytes is not None else memoryview(b"")

        def pump_stdin() -> None:
            nonlocal stdin_off, peer_win, eof_sent
            if stdin_bytes is None:
                return
            while stdin_off < len(data_mv) and peer_win > 0:
                chunk_len = min(len(data_mv) - stdin_off, peer_win, peer_maxpkt, 16384)
                chunk = bytes(data_mv[stdin_off : stdin_off + chunk_len])
                self._send_pkt(b"\x5e" + struct.pack(">I", peer_chan) + self._pack_str(chunk))
                stdin_off += chunk_len
                peer_win -= chunk_len
            if stdin_off >= len(data_mv) and not eof_sent:
                self._send_pkt(b"\x60" + struct.pack(">I", peer_chan))
                eof_sent = True

        while True:
            if exec_accepted:
                pump_stdin()
            p = self._recv_pkt()
            msg = p[0]
            if msg in (2, 4):  # IGNORE / DEBUG
                continue
            if msg == 80:  # GLOBAL_REQUEST
                if len(p) >= 6:
                    nl = struct.unpack(">I", p[1:5])[0]
                    want_reply = p[5 + nl]
                    if want_reply:
                        self._send_pkt(b"\x52")  # REQUEST_FAILURE
                continue
            if msg == 99:  # CHANNEL_SUCCESS
                exec_accepted = True
                pump_stdin()
            elif msg == 100:  # CHANNEL_FAILURE
                raise RuntimeError(f"SSH exec rejected: {cmd}")
            elif msg == 93:  # CHANNEL_WINDOW_ADJUST
                add_win = struct.unpack(">I", p[5:9])[0]
                peer_win += add_win
            elif msg == 94:  # CHANNEL_DATA
                dlen = struct.unpack(">I", p[5:9])[0]
                stdout_buf.extend(p[9 : 9 + dlen])
                local_win_left -= dlen
                if local_win_left < local_init_win // 2:
                    self._send_pkt(b"\x5d" + struct.pack(">II", peer_chan, local_init_win // 2))
                    local_win_left += local_init_win // 2
            elif msg == 95:  # CHANNEL_EXTENDED_DATA
                dlen = struct.unpack(">I", p[9:13])[0]
                stderr_buf.extend(p[13 : 13 + dlen])
                local_win_left -= dlen
                if local_win_left < local_init_win // 2:
                    self._send_pkt(b"\x5d" + struct.pack(">II", peer_chan, local_init_win // 2))
                    local_win_left += local_init_win // 2
            elif msg == 98:  # CHANNEL_REQUEST
                nl = struct.unpack(">I", p[5:9])[0]
                rtype = p[9 : 9 + nl]
                pos = 9 + nl
                want_reply = p[pos]
                pos += 1
                if rtype == b"exit-status" and pos + 4 <= len(p):
                    exit_code = struct.unpack(">I", p[pos : pos + 4])[0]
                if want_reply:
                    self._send_pkt(b"\x63" + struct.pack(">I", peer_chan))
            elif msg == 97:  # CHANNEL_CLOSE
                self._send_pkt(b"\x61" + struct.pack(">I", peer_chan))
                break

        # No exit-status (killed by a signal / connection torn down): treat as transport failure.
        if exit_code is None:
            raise SSHTransportError("SSH channel closed without exit-status")
        return (
            exit_code,
            stdout_buf.decode("utf-8", "replace"),
            stderr_buf.decode("utf-8", "replace"),
        )


def host_key_store(args: argparse.Namespace) -> HostKeyStore:
    path = pathlib.Path(args.known_hosts) if getattr(args, "known_hosts", None) else default_known_hosts()
    return HostKeyStore(path, getattr(args, "host_key", None) or [], bool(getattr(args, "accept_new_host_key", False)))


def system_ssh_hostkey_opts(args: argparse.Namespace) -> List[str]:
    store = host_key_store(args)
    if store.pins:
        raise SystemExit(
            "ERROR: --host-key pins are not supported with --use-system-ssh; "
            "use the default pure-Python SSH client to pin host key fingerprints."
        )
    if store.accept_new:
        raise SystemExit(
            "ERROR: --accept-new-host-key is not supported with --use-system-ssh "
            "(OpenSSH cannot safely append a second key for the same IP without disabling "
            "verification); use the default pure-Python SSH client."
        )
    kh = pathlib.Path(str(store.path) + ".openssh")
    kh.parent.mkdir(parents=True, exist_ok=True)
    # accept-new: trust on first use, refuse a CHANGED key (OpenSSH >= 7.6).
    return ["-o", "StrictHostKeyChecking=accept-new", "-o", f"UserKnownHostsFile={kh}"]


def run_remote(args: argparse.Namespace, cmd: str, stdin_bytes: Optional[bytes] = None, timeout: float = 120.0) -> Tuple[int, str, str]:
    pw = args.password or os.environ.get("RD08_SSH_PASSWORD")
    if args.use_system_ssh:
        ssh_cmd = [
            "ssh",
            "-p",
            str(args.port),
            *system_ssh_hostkey_opts(args),
            "-o",
            "HostKeyAlgorithms=+ssh-rsa",
            "-o",
            "PubkeyAcceptedAlgorithms=+ssh-rsa",
            f"{args.user}@{args.host}",
            cmd,
        ]
        res = subprocess.run(ssh_cmd, input=stdin_bytes, capture_output=True, timeout=timeout, check=False)
        out_s = res.stdout.decode("utf-8", "replace")
        err_s = res.stderr.decode("utf-8", "replace")
        if res.returncode == 255:
            err_low = err_s.lower()
            if (
                "remote host identification has changed" in err_low
                or "host key verification failed" in err_low
                or "offending" in err_low
                or "are you sure you want to continue connecting" in err_low
            ):
                raise HostKeyError(err_s.strip() or "system ssh host key verification failed")
            raise SSHTransportError(
                f"system ssh transport failure (rc=255): {err_s.strip() or 'connection failed'}"
            )
        return res.returncode, out_s, err_s

    if not pw:
        raise SystemExit("ERROR: pass --password <pw> or set RD08_SSH_PASSWORD (or use --use-system-ssh)")

    with PureSSHv2Client(args.host, args.port, args.user, pw, timeout=min(timeout, 20.0),
                         host_keys=host_key_store(args)) as cli:
        return cli.exec_cmd(cmd, stdin_bytes=stdin_bytes, timeout=timeout)


def cmd_fetch(args: argparse.Namespace) -> int:
    gh_bin, gh_env = find_gh_cmd()
    out_dir = pathlib.Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    run_id = args.run_id
    if not run_id:
        # Only the bundle workflow, only the requested branch: "latest successful
        # run of anything" could hand back a docs-only run or another branch.
        list_cmd = [gh_bin, "run", "list", "-R", args.repo, "--workflow", args.workflow,
                    "--status", "success", "--limit", "1",
                    "--json", "databaseId,headBranch,headSha",
                    "-q", '.[0] | "\\(.databaseId) \\(.headBranch) \\(.headSha)"']
        if args.branch:
            list_cmd += ["--branch", args.branch]
        res = subprocess.run(list_cmd, env=gh_env, capture_output=True, text=True, check=True)
        fields = res.stdout.split()
        if len(fields) >= 3 and fields[0] != "null":
            run_id = fields[0]
            print(f"==> Latest successful {args.workflow} run on {fields[1]}: #{run_id} ({fields[2][:12]})")
    if not run_id:
        raise SystemExit(
            f"ERROR: no successful {args.workflow} run found on {args.repo}"
            + (f" branch {args.branch}" if args.branch else ""))

    print(f"==> Downloading {DEFAULT_ARTIFACT} from {args.repo} run #{run_id}...")
    # Remove only what this command itself produces; never wipe whatever else
    # lives in --out (it may well be an existing directory of the user's).
    for name in ("openwrt-boot", "rd08-openwrt-6.18-bundle.tar.gz"):
        item = out_dir / name
        if item.is_dir() and not item.is_symlink():
            shutil.rmtree(item)
        elif item.exists() or item.is_symlink():
            item.unlink()

    subprocess.run(
        [
            gh_bin,
            "run",
            "download",
            run_id,
            "-R",
            args.repo,
            "-n",
            DEFAULT_ARTIFACT,
            "-D",
            str(out_dir),
        ],
        env=gh_env,
        check=True,
    )

    tgz = out_dir / "rd08-openwrt-6.18-bundle.tar.gz"
    if not tgz.is_file():
        raise SystemExit(f"ERROR: expected tarball missing in {out_dir}")
    with tarfile.open(tgz, "r:gz") as tf:
        safe_extractall(tf, out_dir)

    bdir = out_dir / "openwrt-boot"
    manifest = validate_bundle_dir(bdir)
    print(f"==> Bundle ready at {bdir}:")
    for name, (sz, digest) in manifest.items():
        print(f"  {name:<20s}  {sz:10d} bytes  sha256={digest[:16]}...")
    return 0


def cmd_stage(args: argparse.Namespace) -> int:
    src = pathlib.Path(args.bundle).resolve()
    tmp_dir = pathlib.Path("/tmp/rd08-stage-unpack")
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir)
    try:
        bdir = resolve_bundle_source(src, tmp_dir)
        manifest = validate_bundle_dir(bdir)
        print("==> Local bundle verified cleanly.")

        rc, out, err = run_remote(
            args,
            "uname -r; df -k /data/other /data/other_vol | awk 'NR==2 || NR==3 {print $4, $6}'",
        )
        if rc != 0:
            raise SystemExit(f"ERROR checking router state (rc={rc}): {err}")
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        if not lines or not lines[0].startswith("5.4"):
            raise SystemExit(f"ERROR: router must be on stock 5.4 kernel before staging (got: {lines[:1]})")
        for ln in lines[1:]:
            parts = ln.split()
            if len(parts) == 2:
                avail_kb, mnt = int(parts[0]), parts[1]
                if mnt == "/data/other" and avail_kb < 40 * 1024:
                    raise SystemExit(f"ERROR: /data/other has only {avail_kb} KiB free (< 40 MiB)")
                if mnt == "/data/other_vol" and avail_kb < 10 * 1024:
                    raise SystemExit(f"ERROR: /data/other_vol has only {avail_kb} KiB free (< 10 MiB)")

        rc, _, err = run_remote(args, f"mkdir -p {REMOTE_BOOT_DIR}")
        if rc != 0:
            raise SystemExit(f"ERROR creating {REMOTE_BOOT_DIR}: {err}")

        for name, (sz, digest) in manifest.items():
            data = (bdir / name).read_bytes()
            dst = f"{REMOTE_BOOT_DIR}/{name}"
            print(f"==> Uploading {name} ({sz} bytes) -> {dst}...")
            rc, _, err = run_remote(args, f"cat > {dst}.tmp && mv -f {dst}.tmp {dst}", stdin_bytes=data, timeout=180.0)
            if rc != 0:
                raise SystemExit(f"ERROR uploading {name} (rc={rc}): {err}")
            if name in EXECUTABLE_BUNDLE_FILES:
                run_remote(args, f"chmod +x {dst}")

        rc, out, err = run_remote(args, f"cd {REMOTE_BOOT_DIR} && sha256sum " + " ".join(REQUIRED_BUNDLE_FILES))
        if rc != 0:
            raise SystemExit(f"ERROR running remote sha256sum: {err}")
        remote_hashes: Dict[str, str] = {}
        for ln in out.splitlines():
            parts = ln.strip().split()
            if len(parts) >= 2:
                remote_hashes[parts[1]] = parts[0]

        for name, (_, digest) in manifest.items():
            if remote_hashes.get(name) != digest:
                raise SystemExit(f"ERROR: sha256 mismatch on {name}: local={digest} remote={remote_hashes.get(name)}")

        print(f"==> Staging complete and all {len(REQUIRED_BUNDLE_FILES)} SHA256 checksums verified.")
        return 0
    finally:
        if tmp_dir.exists():
            shutil.rmtree(tmp_dir)


def cmd_preflight(args: argparse.Namespace) -> int:
    for sub in ["status", "test-abi", "dry-run", "test-persist", "kmod-dry-run"]:
        print(f"\n==> Running zero-downtime check: {sub}...")
        rc, out, err = run_remote(args, f"sh {REMOTE_BOOT_DIR}/kexec-safe-boot.sh {sub}", timeout=90.0)
        if out:
            print(out.rstrip())
        if err:
            print(err.rstrip(), file=sys.stderr)
        if rc != 0:
            raise SystemExit(f"Preflight failed at step '{sub}' (rc={rc})")
    print("\n==> ALL ZERO-DOWNTIME PREFLIGHT CHECKS PASSED.")
    return 0


def cmd_verify_618(args: argparse.Namespace) -> int:
    script = (
        "echo '=== uname ==='; uname -a; "
        "echo '=== BTF ==='; ls -lh /sys/kernel/btf/vmlinux 2>&1 || true; "
        "echo '=== bpftool feature ==='; bpftool feature 2>&1 | head -n 35 || true; "
        "echo '=== nft list ruleset ==='; nft list ruleset 2>&1 | head -n 40 || true; "
        "echo '=== overlay & storage ==='; mount | grep -E 'other_vol|overlay' || true; df -h /mnt/other_vol 2>&1 || true; "
        "echo '=== network & wifi ==='; ip -4 addr show; iw dev 2>&1 || true; "
        "echo '=== cgroup2 ==='; mount | grep cgroup || true; "
        "echo '=== acceptance gates ==='; "
        "fail=0; "
        "case \"$(uname -r)\" in 6.18*) echo 'GATE kernel=PASS' ;; *) echo 'GATE kernel=FAIL'; fail=1 ;; esac; "
        "if [ -r /sys/kernel/btf/vmlinux ]; then echo 'GATE btf=PASS'; else echo 'GATE btf=FAIL'; fail=1; fi; "
        "if nft list ruleset >/dev/null 2>&1; then echo 'GATE nftables=PASS'; else echo 'GATE nftables=FAIL'; fail=1; fi; "
        "if grep -q 'rd08_isolated=1' /proc/cmdline 2>/dev/null; then "
        "  if awk '$2 == \"/etc\" && $3 == \"overlay\" && $4 ~ /upperdir=\\/mnt\\/other_vol\\/openwrt\\/upper\\/etc(,|$)/ {ok=1} END{exit !ok}' /proc/mounts 2>/dev/null; "
        "  then echo 'GATE etc_overlay=PASS'; else echo 'GATE etc_overlay=FAIL'; fail=1; fi; "
        "fi; "
        "exit $fail"
    )
    rc, out, err = run_remote(args, script, timeout=30.0)
    print(out.rstrip())
    if err:
        print(err.rstrip(), file=sys.stderr)
    return rc


def cmd_dump_log(args: argparse.Namespace) -> int:
    rc, out, err = run_remote(args, f"sh {REMOTE_BOOT_DIR}/kexec-safe-boot.sh dump-log", timeout=45.0)
    if out:
        print(out.rstrip())
    if err:
        print(err.rstrip(), file=sys.stderr)
    if rc == 255:
        raise SSHTransportError("dump-log transport failure (rc=255)")
    if args.save and rc == 0:
        p = pathlib.Path(args.save)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(out + ("\n" + err if err else ""), encoding="utf-8")
        print(f"==> Saved postmortem log to {p}")
    elif args.save and rc != 0:
        print(f"==> WARN: remote dump-log failed (rc={rc}); not writing incomplete log to {args.save}", file=sys.stderr)
    return rc


def cmd_boot_once(args: argparse.Namespace) -> int:
    flags: List[str] = []
    if args.skip_dev_shutdown:
        flags.append("--skip-dev-shutdown")
    if args.skip_syscore:
        flags.append("--skip-syscore")
    if args.no_rmmod:
        flags.append("--no-rmmod")
    flag_str = " ".join(flags)

    # boot_id changes on every boot. `uname -r` alone cannot tell "stock has not
    # jumped yet" from "stock came back after a rollback": both answer 5.4.
    before = remote_boot_id(args)
    if not before:
        raise SystemExit("ERROR: cannot read boot_id from the router (is it up and on stock?)")
    print(f"==> boot_id before kexec: {before}")

    print(f"==> Triggering detached kexec boot-once (flags='{flag_str or 'none'}')...")
    launch_cmd = (
        f"(sleep 1; sh {REMOTE_BOOT_DIR}/kexec-safe-boot.sh boot-once {flag_str}; "
        "echo \"RD08_BOOT_ONCE_EXIT=$?\") >/tmp/rd08-boot-once.log 2>&1 </dev/null &"
    )
    rc, _, err = run_remote(args, launch_cmd, timeout=20.0)
    if rc != 0:
        raise SystemExit(f"ERROR launching boot-once (rc={rc}): {err}")

    print("==> Waiting 12s for kexec handoff & early init...")
    time.sleep(12)

    start_mono = time.monotonic()
    deadline = start_mono + float(args.timeout)
    while time.monotonic() < deadline:
        try:
            bid = remote_boot_id(args)
        except HostKeyError as e:
            print("==> A DIFFERENT SSH host key answered: most likely Linux 6.18 is up with its own dropbear key.")
            print(str(e))
            print("==> After checking the fingerprint, run: verify-618 --accept-new-host-key "
                  "(global option, before the subcommand).")
            return 3
        if bid and bid == before:
            # Still the stock boot that launched us: either quiescing, or the script
            # stopped before the jump (then it has written its exit code). Network
            # drops are expected right here during quiesce, so tolerate transient errors.
            try:
                rc, out, _ = run_remote(args, "grep RD08_BOOT_ONCE_EXIT /tmp/rd08-boot-once.log 2>/dev/null; "
                                              "tail -n 25 /tmp/rd08-boot-once.log 2>/dev/null", timeout=8.0)
            except HostKeyError as e:
                print(str(e))
                return 3
            except Exception:
                time.sleep(1.5)
                continue
            if rc == 0 and "RD08_BOOT_ONCE_EXIT=" in out:
                print("==> boot-once stopped BEFORE the jump (stock never left):")
                print(out.rstrip())
                return 1
        elif bid:
            try:
                rc, out, _ = run_remote(args, "uname -r", timeout=8.0)
            except HostKeyError as e:
                print(str(e))
                return 3
            except Exception:
                time.sleep(1.5)
                continue
            rel = out.strip() if rc == 0 else ""
            elapsed = int(time.monotonic() - start_mono)
            print(f"==> Router is on a new boot ({bid}) [+{elapsed}s]: kernel={rel or '?'}")
            if rel.startswith("6.18"):
                print("==> Linux 6.18 OpenWrt SSH is ONLINE! Running functional acceptance gate (verify-618)...")
                try:
                    vrc = cmd_verify_618(args)
                except HostKeyError as e:
                    print(str(e))
                    return 3
                except (SSHTransportError, OSError, EOFError, TimeoutError, subprocess.TimeoutExpired, RuntimeError) as e:
                    print(f"==> Transient SSH error during verify-618 ({e}); retrying until deadline...")
                    time.sleep(4)
                    continue
                if vrc == 255:
                    print("==> Transient SSH transport failure during verify-618 (rc=255); retrying until deadline...")
                    time.sleep(4)
                    continue
                if vrc == 0:
                    print("==> SUCCESS: Linux 6.18 OpenWrt booted and passed acceptance gates.")
                    return 0
                print(f"==> DEGRADED: Linux 6.18 SSH is online, but verify-618 acceptance failed (rc={vrc}).")
                return vrc
            if rel.startswith("6."):
                print(f"==> ERROR: unexpected Linux 6.x kernel version '{rel}' (expected 6.18.*).")
                return 1
            if rel.startswith("5.4"):
                print("==> ROLLBACK DETECTED: Router returned to stock 5.4; collecting post-mortem logs...")
                ts = time.strftime("%Y%m%d-%H%M%S")
                save_path = pathlib.Path("build") / f"postmortem-{ts}.log"
                save_args = argparse.Namespace(**vars(args), save=str(save_path))
                try:
                    drc = cmd_dump_log(save_args)
                except HostKeyError as e:
                    print(str(e))
                    return 3
                except (SSHTransportError, OSError, EOFError, TimeoutError, subprocess.TimeoutExpired, RuntimeError) as e:
                    print(f"==> Transient SSH error collecting post-mortem log ({e}); retrying until deadline...")
                    time.sleep(4)
                    continue
                if drc == 255:
                    print("==> Transient SSH transport failure collecting post-mortem log (rc=255); retrying until deadline...")
                    time.sleep(4)
                    continue
                if drc != 0:
                    print(f"==> WARN: remote dump-log exited rc={drc}; post-mortem log collection failed.", file=sys.stderr)
                return 1
        time.sleep(1.5)

    raise SystemExit(f"ERROR: Timed out after {args.timeout}s waiting for router {args.host} SSH.")


def remote_boot_id(args: argparse.Namespace) -> Optional[str]:
    """Kernel boot_id: changes on every boot, unlike `uname -r` (same on a stock reboot)."""
    try:
        rc, out, _ = run_remote(args, "cat /proc/sys/kernel/random/boot_id", timeout=3.0)
    except HostKeyError:
        raise
    except Exception:
        return None
    bid = out.strip()
    return bid if rc == 0 and bid else None


def cmd_wdt_canary(args: argparse.Namespace) -> int:
    """Prove a KPSS WDT bite (stock wedged, IRQs masked) returns to stock, not download mode."""
    before = remote_boot_id(args)
    if not before:
        raise SystemExit("ERROR: cannot read boot_id from the router (is it up and on stock?)")
    print(f"==> boot_id before canary: {before}")
    launch_cmd = (
        f"(sleep 1; sh {REMOTE_BOOT_DIR}/kexec-safe-boot.sh wdt-canary {int(args.bite)}) "
        ">/tmp/rd08-wdt-canary.log 2>&1 </dev/null &"
    )
    rc, _, err = run_remote(args, launch_cmd, timeout=20.0)
    if rc != 0:
        raise SystemExit(f"ERROR launching wdt-canary (rc={rc}): {err}")

    start = time.monotonic()
    print(f"==> Canary armed: expect a WDT reset in ~{args.bite}s, then a stock boot (polling up to {args.timeout}s)...")
    time.sleep(float(args.bite) + 5.0)
    no_bite_after = float(args.bite) + 30.0
    while time.monotonic() - start < float(args.timeout):
        try:
            bid = remote_boot_id(args)
        except HostKeyError as e:
            print(str(e))
            return 3
        if bid and bid != before:
            print(f"==> Router is back on a new boot ({bid}); reading the canary result...")
            try:
                rc, out, err = run_remote(args, f"sh {REMOTE_BOOT_DIR}/kexec-safe-boot.sh wdt-canary-result", timeout=45.0)
            except HostKeyError as e:
                print(str(e))
                return 3
            except Exception:
                time.sleep(4)
                continue
            print(out.rstrip())
            if err:
                print(err.rstrip(), file=sys.stderr)
            return rc
        if bid == before and time.monotonic() - start > no_bite_after:
            print("==> FAIL: still the same boot well past the bite deadline -- no WDT bite happened.")
            try:
                rc, out, _ = run_remote(args, f"sh {REMOTE_BOOT_DIR}/kexec-safe-boot.sh wdt-canary-result; "
                                              "cat /tmp/rd08-wdt-canary.log", timeout=45.0)
                print(out.rstrip())
            except HostKeyError as e:
                print(str(e))
                return 3
            except Exception as e:
                print(f"==> WARN: could not read canary log: {e}", file=sys.stderr)
            return 1
        time.sleep(4)

    raise SystemExit(
        f"ERROR: the router did not come back within {args.timeout}s. It is most likely stuck in "
        "Qualcomm download/crashdump mode: power-cycle it and do NOT run boot-once until this is fixed."
    )


def cmd_reboot_stock(args: argparse.Namespace) -> int:
    rc, out, err = run_remote(args, "/usr/sbin/rd08-reboot-stock", timeout=20.0)
    if out:
        print(out.rstrip())
    if err:
        print(err.rstrip(), file=sys.stderr)
    return rc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="RD08 Xiaomi BE6500 Pro staged Linux 6.18 kexec helper")
    p.add_argument("--host", default=DEFAULT_HOST)
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--user", default=DEFAULT_USER)
    p.add_argument("--password", default=None, help="SSH password (or set RD08_SSH_PASSWORD)")
    p.add_argument("--use-system-ssh", action="store_true", help="Use system `ssh` binary instead of pure-Python SSHv2")
    p.add_argument("--known-hosts", default=None,
                   help="host key store (default $RD08_KNOWN_HOSTS or ~/.config/rd08-bringup/known_hosts)")
    p.add_argument("--host-key", action="append", default=[], metavar="SHA256:...",
                   help="pin an expected SSH host key fingerprint (repeatable; overrides the store)")
    p.add_argument("--accept-new-host-key", action="store_true",
                   help="accept and remember an unknown host key for a known address (e.g. first login to 6.18)")

    sub = p.add_subparsers(dest="command", required=True)

    sp_fetch = sub.add_parser("fetch", help="Download rd08-openwrt-6.18-bundle artifact from GitHub Actions")
    sp_fetch.add_argument("--repo", default=DEFAULT_REPO)
    sp_fetch.add_argument("--run-id", default=None)
    sp_fetch.add_argument("--workflow", default="build-rd08-6.18.yml",
                          help="workflow file whose latest successful run to fetch")
    sp_fetch.add_argument("--branch", default="main", help="branch of that run ('' = any branch)")
    sp_fetch.add_argument("--out", default="build/bundle")

    sp_stage = sub.add_parser("stage", help="Safely upload bundle to /data/other/openwrt-boot on stock 5.4")
    sp_stage.add_argument("--bundle", default="build/bundle/openwrt-boot")

    sub.add_parser("preflight", help="Run zero-downtime status/test-abi/dry-run/test-persist/kmod-dry-run")

    sp_boot = sub.add_parser("boot-once", help="Trigger one-shot kexec into 6.18 and poll until 6.18 or rollback")
    sp_boot.add_argument("--skip-dev-shutdown", action="store_true")
    sp_boot.add_argument("--skip-syscore", action="store_true")
    sp_boot.add_argument("--no-rmmod", action="store_true")
    # 6.18 cold-boots an initramfs, mounts UBIFS/overlay and runs uci-defaults
    # before SSH answers; 150s was too tight and misread a slow-but-OK boot as a
    # failure. 300s comfortably covers a healthy boot while still well under a
    # genuine hang's WDT rollback.
    sp_boot.add_argument("--timeout", type=int, default=300)

    sub.add_parser("verify-618", help="Verify Linux 6.18 BTF, bpftool, nftables, overlay, network, wifi")

    sp_dump = sub.add_parser("dump-log", help="Collect 4-layer kexec + ramoops + 6.18 diag logs from stock 5.4")
    sp_dump.add_argument("--save", default=None)

    sub.add_parser("reboot-stock", help="Reboot cleanly from OpenWrt 6.18 back to stock MiWiFi")

    sp_canary = sub.add_parser(
        "wdt-canary",
        help="Run before the first boot-once: prove a HW WDT bite (stock wedged) returns to stock, not download mode",
    )
    sp_canary.add_argument("--bite", type=int, default=10, choices=range(5, 31), metavar="5..30",
                           help="WDT bite timeout in seconds (default 10)")
    sp_canary.add_argument("--timeout", type=int, default=240,
                           help="seconds to wait for the stock reboot (default 240)")
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    dispatch = {
        "fetch": cmd_fetch,
        "stage": cmd_stage,
        "preflight": cmd_preflight,
        "boot-once": cmd_boot_once,
        "verify-618": cmd_verify_618,
        "dump-log": cmd_dump_log,
        "reboot-stock": cmd_reboot_stock,
        "wdt-canary": cmd_wdt_canary,
    }
    return dispatch[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
