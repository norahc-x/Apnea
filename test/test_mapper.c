#include "../loader/elf_parser.h"
#include "../loader/mapper.h"
#include "../common/types.h"
#include "../common/errors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <elf.h>

static void print_segments(const mapped_elf_t *me)
{
    printf("\nMapped segments:\n");
    printf("  %-3s %-18s %-12s %s\n", "#", "Address", "Size", "Prot");
    for (size_t i = 0; i < me->segment_count; i++)
    {
        const mapped_segment_t *s = &me->segments[i];
        char prot[4] = "---";
        if (s->prot & PROT_READ)  prot[0] = 'R';
        if (s->prot & PROT_WRITE) prot[1] = 'W';
        if (s->prot & PROT_EXEC)  prot[2] = 'X';
        printf("  %-3zu %-18p 0x%010zx %s\n", i, s->addr, s->size, prot);
    }
}

static void print_proc_maps(void)
{
    printf("\n/proc/self/maps:\n");
    fflush(stdout);

    FILE *f = fopen("/proc/self/maps", "r");
    if (f == NULL)
    {
        fprintf(stderr, "Cannot open /proc/self/maps: %s\n", strerror(errno));
        return;
    }

    char line[512];
    while (fgets(line, sizeof(line), f) != NULL)
    {
        printf("  %s", line);
    }

    fclose(f);
}

int main(int argc, char **argv)
{
    if (argc != 2)
    {
        fprintf(stderr, "Usage: %s <elf-file>\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *path = argv[1];

    int fd = open(path, O_RDONLY);
    if (fd < 0)
    {
        fprintf(stderr, "open(%s): %s\n", path, strerror(errno));
        return EXIT_FAILURE;
    }

    struct stat st;
    if (fstat(fd, &st) < 0)
    {
        fprintf(stderr, "fstat: %s\n", strerror(errno));
        close(fd);
        return EXIT_FAILURE;
    }
    size_t size = (size_t)st.st_size;

    byte_t *buf = malloc(size);
    if (buf == NULL)
    {
        fprintf(stderr, "malloc: out of memory\n");
        close(fd);
        return EXIT_FAILURE;
    }

    size_t total = 0;
    while (total < size)
    {
        ssize_t n = read(fd, buf + total, size - total);
        if (n < 0)
        {
            fprintf(stderr, "read: %s\n", strerror(errno));
            free(buf);
            close(fd);
            return EXIT_FAILURE;
        }
        if (n == 0)
        {
            fprintf(stderr, "read: unexpected EOF\n");
            free(buf);
            close(fd);
            return EXIT_FAILURE;
        }
        total += (size_t)n;
    }
    close(fd);

    parsed_elf_t parsed;
    apn_error_t ret = elf_parse(buf, size, &parsed);
    if (ret != APN_OK)
    {
        fprintf(stderr, "elf_parse: %s (%d)\n", apn_strerror(ret), ret);
        free(buf);
        return EXIT_FAILURE;
    }

    mapped_elf_t mapped;
    ret = mapper_map_segments(&parsed, &mapped);
    if (ret != APN_OK)
    {
        fprintf(stderr, "mapper_map_segments: %s (%d)\n", apn_strerror(ret), ret);
        free(buf);
        return EXIT_FAILURE;
    }

    printf("File:  %s\n", path);
    printf("Type:  %s\n", parsed.type == ET_EXEC ? "ET_EXEC" : "ET_DYN");
    printf("Base:  %p\n", mapped.base);
    printf("Total: %zu byte\n", mapped.total_size);
    printf("Entry: 0x%lx\n", (unsigned long)mapped.entry);

    print_segments(&mapped);
    print_proc_maps();

    mapper_unmap_segments(&mapped);
    free(buf);

    return EXIT_SUCCESS;
}
