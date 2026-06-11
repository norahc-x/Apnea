#include "../loader/elf_parser.h"
#include "../common/types.h"
#include "../common/errors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <elf.h>

static void print_elf_summary(const parsed_elf_t *e)
{
    printf("ELF summary:\n");
    printf("  type:     %u (%s)\n", e->type,
           e->type == ET_EXEC ? "EXEC" :
           e->type == ET_DYN  ? "DYN"  : "?");
    printf("  machine:  %u (%s)\n", e->machine,
           e->machine == EM_X86_64  ? "x86_64"  :
           e->machine == EM_AARCH64 ? "aarch64" : "?");
    printf("  entry:    0x%lx\n", (unsigned long)e->entry);
    printf("  phnum:    %u\n", e->phnum);
    printf("  buf_size: %zu\n", e->buf_size);
}

static void print_phdrs(const parsed_elf_t *e)
{
    printf("\nProgram headers:\n");
    printf("  %-16s %-18s %-18s %-18s %-18s %s\n",
           "Type", "Offset", "VirtAddr", "FileSize", "MemSize", "Flags");

    for (u16 i = 0; i < e->phnum; i++)
    {
        const Elf64_Phdr *ph = &e->phdrs[i];
        char flags[4] = "...";
        if (ph->p_flags & PF_R) flags[0] = 'R';
        if (ph->p_flags & PF_W) flags[1] = 'W';
        if (ph->p_flags & PF_X) flags[2] = 'E';

        printf("  %-16s 0x%016lx 0x%016lx 0x%016lx 0x%016lx %s\n",
               elf_phdr_type_str(ph->p_type),
               (unsigned long)ph->p_offset,
               (unsigned long)ph->p_vaddr,
               (unsigned long)ph->p_filesz,
               (unsigned long)ph->p_memsz,
               flags);
    }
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
        fprintf(stderr, "fstat(%s): %s\n", path, strerror(errno));
        close(fd);
        return EXIT_FAILURE;
    }
    size_t size = (size_t)st.st_size;


    byte_t *buf = malloc(size);
    if (buf == NULL)
    {
        fprintf(stderr, "malloc(%zu): out of memory\n", size);
        close(fd);
        return EXIT_FAILURE;
    }


    size_t total = 0;
    while (total < size)
    {
        ssize_t n = read(fd, buf + total, size - total);
        if (n < 0)
        {
            fprintf(stderr, "read(%s): %s\n", path, strerror(errno));
            free(buf);
            close(fd);
            return EXIT_FAILURE;
        }
        if (n == 0)
        {
            fprintf(stderr, "read(%s): unexpected EOF at offset %zu\n",
                    path, total);
            free(buf);
            close(fd);
            return EXIT_FAILURE;
        }
        total += (size_t)n;
    }
    close(fd);


    parsed_elf_t elf;
    apn_error_t ret = elf_parse(buf, size, &elf);
    if (ret != APN_OK)
    {
        fprintf(stderr, "elf_parse: %s (%d)\n", apn_strerror(ret), ret);
        free(buf);
        return EXIT_FAILURE;
    }


    printf("File: %s\n", path);
    print_elf_summary(&elf);
    print_phdrs(&elf);


    free(buf);
    return EXIT_SUCCESS;
}
