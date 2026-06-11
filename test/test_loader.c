#include "../loader/loader.h"
#include "../common/types.h"
#include "../common/errors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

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

    char *payload_argv[2];
    payload_argv[0] = (char *)path;
    payload_argv[1] = NULL;

    fprintf(stderr, "[loader] calling loader_exec()\n");
    fflush(stderr);

    apn_error_t ret = loader_exec(buf, size, 1, payload_argv, envp);

    fprintf(stderr, "loader_exec failed: %s (%d)\n", apn_strerror(ret), ret);
    free(buf);
    return EXIT_FAILURE;
}
