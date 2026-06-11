#define _POSIX_C_SOURCE 200809L

#include "../../sleep/sleep_engine.h"
#include "../../common/errors.h"
#include "../../common/types.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/utsname.h>
#include <sys/sysinfo.h>
#include <time.h>

#define BEACON_ITERATIONS  3

#define SLEEP_SEC          5

#define REPORT_PATH        "/tmp/apnea_validation_report.log"

#define REPORT_MAX         8192

static size_t read_proc_line(const char *path, char *out, size_t out_size)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, out, out_size - 1);
    close(fd);
    if (n <= 0) { out[0] = '\0'; return 0; }
    out[n] = '\0';

    char *nl = strchr(out, '\n');
    if (nl) { *nl = '\0'; n = nl - out; }
    return (size_t)n;
}

static size_t build_report(unsigned iter, char *buf, size_t buf_size)
{
    struct utsname un;
    if (uname(&un) < 0) memset(&un, 0, sizeof(un));

    char hostname[256] = {0};
    gethostname(hostname, sizeof(hostname) - 1);

    struct sysinfo si;
    if (sysinfo(&si) < 0) memset(&si, 0, sizeof(si));

    char cmdline[256] = {0};
    read_proc_line("/proc/cmdline", cmdline, sizeof(cmdline));

    time_t now = time(NULL);

    int n = snprintf(buf, buf_size,
        "[iter=%u ts=%ld]\n"
        "host=%s\n"
        "sys=%s rel=%s ver=%s mach=%s\n"
        "kernel_cmdline=%s\n"
        "uptime=%ld loads=%lu,%lu,%lu\n"
        "ncpu=%d mem_total_kb=%lu\n"
        "------------------------\n",
        iter, (long)now,
        hostname,
        un.sysname, un.release, un.version, un.machine,
        cmdline,
        (long)si.uptime, si.loads[0], si.loads[1], si.loads[2],
        get_nprocs(), si.totalram / 1024);

    return (n > 0) ? (size_t)n : 0;
}

static int append_report(const char *block, size_t len)
{
    int fd = open(REPORT_PATH, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return -1;
    ssize_t n = write(fd, block, len);
    close(fd);
    return (n == (ssize_t)len) ? 0 : -1;
}

static void cleanup_report(void)
{
    unlink(REPORT_PATH);
}

int main(int argc, char **argv, char **envp)
{
    (void)argc; (void)argv; (void)envp;

    setvbuf(stdout, NULL, _IOLBF, 0);
    setvbuf(stderr, NULL, _IOLBF, 0);

    fprintf(stderr,
        "[payload] Apnea benign validation payload starting.\n"
        "[payload] Iterations: %d, sleep per iter: %d sec, report: %s\n",
        BEACON_ITERATIONS, SLEEP_SEC, REPORT_PATH);

    char report[REPORT_MAX];

    for (unsigned i = 1; i <= BEACON_ITERATIONS; i++)
    {

        size_t n = build_report(i, report, sizeof(report));
        if (n == 0)
        {
            fprintf(stderr, "[payload] iter %u: build_report failed\n", i);
            cleanup_report();
            return 1;
        }
        fprintf(stderr,
            "[payload] iter %u: collected %zu bytes of host info\n",
            i, n);

        if (append_report(report, n) < 0)
        {
            fprintf(stderr, "[payload] iter %u: append_report failed\n", i);
            cleanup_report();
            return 1;
        }
        fprintf(stderr,
            "[payload] iter %u: appended to %s\n", i, REPORT_PATH);

        fprintf(stderr,
            "[payload] iter %u: entering sleep cycle (%d sec)...\n",
            i, SLEEP_SEC);
        fflush(stderr);

        apn_error_t ret = apn_sleep_cycle_self(SLEEP_SEC, 0);
        if (ret != APN_OK)
        {
            fprintf(stderr,
                "[payload] iter %u: sleep_cycle_self failed: %s (%d)\n",
                i, apn_strerror(ret), ret);
            cleanup_report();
            return 1;
        }

        fprintf(stderr,
            "[payload] iter %u: woke up — code/data alive\n", i);
    }

    fprintf(stderr,
        "[payload] %d iterations complete. Cleaning up.\n",
        BEACON_ITERATIONS);
    cleanup_report();

    fprintf(stderr,
        "[payload] EXIT 0 — validation complete.\n");
    return 0;
}
