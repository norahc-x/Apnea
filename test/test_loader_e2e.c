#include "../loader/elf_parser.h"
#include "../loader/mapper.h"
#include "../loader/relocator.h"
#include "../loader/stack_builder.h"
#include "../loader/entry_x64.h"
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

int main(int argc, char **argv, char **envp)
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
        fprintf(stderr, "malloc failed\n");
        close(fd);
        return EXIT_FAILURE;
    }
    size_t total = 0;
    while (total < size)
    {
        ssize_t n = read(fd, buf + total, size - total);
        if (n <= 0)
        {
            fprintf(stderr, "read: %s\n", strerror(errno));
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

    ret = relocator_apply(&mapped, &parsed);
    if (ret != APN_OK)
    {
        fprintf(stderr, "relocator_apply: %s (%d)\n", apn_strerror(ret), ret);
        mapper_unmap_segments(&mapped);
        free(buf);
        return EXIT_FAILURE;
    }

    char *payload_argv[2];
    payload_argv[0] = (char *)path;
    payload_argv[1] = NULL;

    stack_info_t stack;
    ret = stack_build(&mapped, &parsed, 1, payload_argv, envp, &stack);
    if (ret != APN_OK)
    {
        fprintf(stderr, "stack_build: %s (%d)\n", apn_strerror(ret), ret);
        mapper_unmap_segments(&mapped);
        free(buf);
        return EXIT_FAILURE;
    }

    fprintf(stderr, "[loader] jumping to entry=%p with rsp=%p\n",
            (void *)(uintptr_t)mapped.entry, stack.rsp);
    fflush(stderr);

    apn_jump_to_entry(stack.rsp, (void *)(uintptr_t)mapped.entry);

    return EXIT_FAILURE;
}
