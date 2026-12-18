#include "../include/rd08_kexec_uapi.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define PERSISTENT_RAM_SIG 0x43474244U /* "DBGC" */

struct persistent_ram_buffer_hdr {
	uint32_t sig;
	uint32_t start;
	uint32_t size;
};

static int dump_ramoops_buffer(const uint8_t *buf, size_t total_size, FILE *out)
{
	size_t off = 0;
	int found = 0;

	/*
	 * Scan 4KB page boundaries (ramoops zones are page-aligned).
	 * Each persistent_ram_buffer has sig == 0x43474244, followed by start & size.
	 */
	while (off + sizeof(struct persistent_ram_buffer_hdr) <= total_size) {
		struct persistent_ram_buffer_hdr hdr;
		memcpy(&hdr, buf + off, sizeof(hdr));

		if (hdr.sig == PERSISTENT_RAM_SIG) {
			size_t max_payload = total_size - (off + sizeof(hdr));
			if (hdr.size > 0 && hdr.size <= max_payload && hdr.start <= hdr.size) {
				const uint8_t *payload = buf + off + sizeof(hdr);
				size_t tail_len = hdr.size - hdr.start;
				fprintf(out, "=== RAMOOPS ZONE @ +0x%zx (start=%u size=%u) ===\n",
				        off, hdr.start, hdr.size);
				if (tail_len > 0)
					fwrite(payload + hdr.start, 1, tail_len, out);
				if (hdr.start > 0)
					fwrite(payload, 1, hdr.start, out);
				fputc('\n', out);
				found++;
				off += sizeof(hdr) + hdr.size;
				off = (off + 4095U) & ~4095U;
				continue;
			}
		}
		off += 4096U;
	}
	return found;
}

int main(int argc, char **argv)
{
	uint64_t phys_addr = RD08_RAMOOPS_ADDR;
	size_t size = RD08_RAMOOPS_SIZE;
	const char *mem_path = "/dev/mem";
	const char *raw_out = NULL;
	int is_file = 0;
	int i, fd, found = 0;
	const uint8_t *mem_buf = NULL;
	uint8_t *heap_buf = NULL;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--addr") == 0 && i + 1 < argc) phys_addr = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--size") == 0 && i + 1 < argc) size = (size_t)strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--mem") == 0 && i + 1 < argc) mem_path = argv[++i];
		else if (strcmp(argv[i], "--file") == 0 && i + 1 < argc) { mem_path = argv[++i]; is_file = 1; }
		else if (strcmp(argv[i], "--raw") == 0 && i + 1 < argc) raw_out = argv[++i];
		else {
			fprintf(stderr, "Usage: %s [--addr 0x%llx] [--size 0x%llx] [--mem /dev/mem | --file dump.bin] [--raw out.bin]\n",
			        argv[0], (unsigned long long)RD08_RAMOOPS_ADDR, (unsigned long long)RD08_RAMOOPS_SIZE);
			return 2;
		}
	}

	fd = open(mem_path, O_RDONLY);
	if (fd < 0) {
		perror("open");
		return 1;
	}

	if (is_file) {
		heap_buf = malloc(size);
		if (!heap_buf) {
			close(fd);
			return 1;
		}
		ssize_t n = read(fd, heap_buf, size);
		if (n <= 0) {
			perror("read");
			free(heap_buf);
			close(fd);
			return 1;
		}
		size = (size_t)n;
		mem_buf = heap_buf;
	} else {
		void *m = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, (off_t)phys_addr);
		if (m == MAP_FAILED) {
			perror("mmap(/dev/mem)");
			close(fd);
			return 1;
		}
		mem_buf = (const uint8_t *)m;
	}

	if (raw_out) {
		FILE *rf = fopen(raw_out, "wb");
		if (!rf) {
			perror("fopen(--raw)");
		} else {
			fwrite(mem_buf, 1, size, rf);
			fclose(rf);
		}
	}

	found = dump_ramoops_buffer(mem_buf, size, stdout);
	if (found == 0)
		printf("No ramoops DBGC zones found at 0x%llx (%zu bytes)\n",
		       (unsigned long long)phys_addr, size);

	if (heap_buf)
		free(heap_buf);
	else
		munmap((void *)(uintptr_t)mem_buf, size);
	close(fd);
	return (found > 0) ? 0 : 3;
}
