#include "stager_blob.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>

static const unsigned char exit42_payload[] = {
    0x31, 0xff,
    0x40, 0xb7, 0x2a,
    0x6a, 0x3c,
    0x58,
    0x0f, 0x05
};

static unsigned char *slurp_file(const char *path, size_t *out_size)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) < 0) { close(fd); return NULL; }
    size_t n = (size_t)st.st_size;
    unsigned char *buf = (unsigned char *)malloc(n);
    if (buf == NULL) { close(fd); return NULL; }
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, buf + got, n - got);
        if (r <= 0) { free(buf); close(fd); return NULL; }
        got += (size_t)r;
    }
    close(fd);
    *out_size = n;
    return buf;
}

int main(int argc, char **argv)
{
    const unsigned char *payload = exit42_payload;
    size_t payload_len = sizeof(exit42_payload);
    unsigned char *slurped = NULL;
    const char *payload_label = "embedded exit(42)";

    if (argc >= 2)
    {
        size_t n = 0;
        slurped = slurp_file(argv[1], &n);
        if (slurped == NULL)
        {
            fprintf(stderr, "[test] cannot read payload %s\n", argv[1]);
            return 1;
        }
        payload = slurped;
        payload_len = n;
        payload_label = argv[1];
    }

    size_t page = 4096;
    void *stager_page = mmap(NULL, page,
                             PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stager_page == MAP_FAILED)
    {
        perror("mmap stager_page");
        free(slurped);
        return 1;
    }
    memcpy(stager_page, apn_stager_blob, apn_stager_blob_len);
    if (mprotect(stager_page, page, PROT_READ | PROT_EXEC) < 0)
    {
        perror("mprotect stager_page");
        munmap(stager_page, page);
        free(slurped);
        return 1;
    }

    fprintf(stderr, "[test] stager: %p (%zu bytes)\n",
            stager_page, apn_stager_blob_len);
    fprintf(stderr, "[test] payload: %s (%zu bytes)\n",
            payload_label, payload_len);

    int pipefd[2];
    if (pipe(pipefd) < 0)
    {
        perror("pipe");
        free(slurped);
        return 1;
    }

    pid_t child = fork();
    if (child < 0)
    {
        perror("fork");
        free(slurped);
        return 1;
    }

    if (child == 0)
    {

        close(pipefd[1]);
        if (dup2(pipefd[0], 0) < 0) _exit(99);
        close(pipefd[0]);

        union { void *obj; void (*fn)(void); } jumper;
        jumper.obj = stager_page;
        jumper.fn();

        _exit(99);
    }

    close(pipefd[0]);
    ssize_t written = write(pipefd[1], payload, payload_len);
    if (written != (ssize_t)payload_len)
    {
        perror("write");
        free(slurped);
        return 1;
    }
    close(pipefd[1]);

    int status;
    if (waitpid(child, &status, 0) < 0)
    {
        perror("waitpid");
        free(slurped);
        return 1;
    }

    munmap(stager_page, page);
    free(slurped);

    if (WIFEXITED(status))
    {
        int code = WEXITSTATUS(status);
        fprintf(stderr, "[test] child exit code: %d\n", code);

        int expected = -1;
        if (payload == exit42_payload) expected = 42;

        if (expected >= 0)
        {
            if (code == expected)
            {
                printf("[PASS] stager → payload → exit(%d)\n", code);
                return 0;
            }
            fprintf(stderr, "[FAIL] expected exit(%d), got exit(%d)\n",
                    expected, code);
            return 1;
        }

        printf("[PASS] stager → payload → exit(%d)\n", code);
        return 0;
    }
    if (WIFSIGNALED(status))
    {
        fprintf(stderr, "[FAIL] child killed by signal %d\n",
                WTERMSIG(status));
        return 1;
    }
    fprintf(stderr, "[FAIL] child unexpected status 0x%x\n", status);
    return 1;
}
