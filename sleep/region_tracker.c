#include "region_tracker.h"
#include "../common/log.h"
#include "../common/syscall_raw.h"

#include <sys/mman.h>

#define APN_MAPS_BUF_SIZE (64 * 1024)
static char apn_maps_buf[APN_MAPS_BUF_SIZE];

static const char APN_MAPS_PATH[] = "/proc/self/maps";

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static const char *parse_hex_ul(const char *s, const char *end, unsigned long *out)
{
    unsigned long v = 0;
    while (s < end)
    {
        int d = hex_digit(*s);
        if (d < 0) break;
        v = (v << 4) | (unsigned long)d;
        s++;
    }
    *out = v;
    return s;
}

static const char *skip_to_space(const char *s, const char *end)
{
    while (s < end && *s != ' ' && *s != '\t' && *s != '\n') s++;
    return s;
}

static const char *skip_spaces(const char *s, const char *end)
{
    while (s < end && (*s == ' ' || *s == '\t')) s++;
    return s;
}

static int parse_perms(const char *perms)
{
    int prot = 0;
    if (perms[0] == 'r') prot |= PROT_READ;
    if (perms[1] == 'w') prot |= PROT_WRITE;
    if (perms[2] == 'x') prot |= PROT_EXEC;

    return prot;
}

static int should_skip(const char *path, size_t path_len)
{
    if (path_len == 0) return 0;
    if (path[0] == '[')
    {
        if (path_len >= 6 &&
            path[1] == 'h' && path[2] == 'e' &&
            path[3] == 'a' && path[4] == 'p' && path[5] == ']')
            return 0;
        return 1;
    }
    return 1;
}

static ssize_t read_maps_buffer(void)
{
    long fd = sys_open(APN_MAPS_PATH, APN_O_RDONLY, 0);
    if (fd < 0)
    {
        LOG_ERR("region_track: sys_open(/proc/self/maps) failed errno=%ld",
                -(long)fd);
        return -1;
    }

    size_t total = 0;
    while (total < APN_MAPS_BUF_SIZE)
    {
        ssize_t n = sys_read((int)fd,
                             apn_maps_buf + total,
                             APN_MAPS_BUF_SIZE - total);
        if (n < 0)
        {
            LOG_ERR("region_track: sys_read failed errno=%ld", -(long)n);
            sys_close((int)fd);
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    sys_close((int)fd);

    if (total >= APN_MAPS_BUF_SIZE)
        LOG_WARN("region_track: maps file >= %d bytes — truncated",
                 APN_MAPS_BUF_SIZE);

    return (ssize_t)total;
}

typedef struct parsed_line
{
    unsigned long  start;
    unsigned long  end;
    int            prot;
    const char    *path;
    size_t         path_len;
    int            ok;
} parsed_line_t;

static void parse_line(const char *p, const char *line_end, parsed_line_t *pl)
{
    pl->ok = 0;

    const char *q = parse_hex_ul(p, line_end, &pl->start);
    if (q == line_end || *q != '-') return;
    q++;
    q = parse_hex_ul(q, line_end, &pl->end);
    if (q == line_end || *q != ' ') return;
    q = skip_spaces(q, line_end);

    if (line_end - q < 4) return;
    pl->prot = parse_perms(q);
    q += 4;
    if (q == line_end || *q != ' ') return;
    q = skip_spaces(q, line_end);

    for (int i = 0; i < 3; i++)
    {
        q = skip_to_space(q, line_end);
        q = skip_spaces(q, line_end);
    }

    pl->path     = q;
    pl->path_len = (size_t)(line_end - q);

    while (pl->path_len > 0 &&
           (pl->path[pl->path_len - 1] == ' ' ||
            pl->path[pl->path_len - 1] == '\t'))
        pl->path_len--;

    pl->ok = 1;
}

static int append_region(region_list_t *out, void *addr, size_t size, int prot)
{
    if (size == 0) return 1;
    if (out->count >= APN_REGION_MAX)
    {
        LOG_ERR("region_track: region list full (> %d)", APN_REGION_MAX);
        return 0;
    }
    region_t *r = &out->regions[out->count++];
    r->addr = addr;
    r->size = size;
    r->prot = prot;
    return 1;
}

apn_error_t region_track(region_list_t *out)
{
    if (out == NULL) return APN_ERR_INVALID_ARG;
    out->count = 0;

    ssize_t total = read_maps_buffer();
    if (total < 0) return APN_ERR_MAP_FAILED;

    const char *p   = apn_maps_buf;
    const char *end = apn_maps_buf + total;

    while (p < end)
    {
        const char *line_end = p;
        while (line_end < end && *line_end != '\n') line_end++;

        parsed_line_t pl;
        parse_line(p, line_end, &pl);

        if (pl.ok && !should_skip(pl.path, pl.path_len))
        {
            if (!append_region(out, (void *)pl.start,
                               (size_t)(pl.end - pl.start), pl.prot))
                return APN_ERR_UNSUPPORTED_TYPE;
        }

        if (line_end < end) p = line_end + 1;
        else break;
    }

    LOG_INFO("region_track: found %zu anonymous regions", out->count);
    return APN_OK;
}

apn_error_t region_track_exclude(region_list_t *out,
                                 const void *exclude_start,
                                 const void *exclude_end)
{
    if (out == NULL) return APN_ERR_INVALID_ARG;
    if (exclude_end < exclude_start) return APN_ERR_INVALID_ARG;
    out->count = 0;

    ssize_t total = read_maps_buffer();
    if (total < 0) return APN_ERR_MAP_FAILED;

    unsigned long ex_lo = (unsigned long)exclude_start;
    unsigned long ex_hi = (unsigned long)exclude_end;

    const char *p   = apn_maps_buf;
    const char *end = apn_maps_buf + total;

    while (p < end)
    {
        const char *line_end = p;
        while (line_end < end && *line_end != '\n') line_end++;

        parsed_line_t pl;
        parse_line(p, line_end, &pl);

        if (line_end < end) p = line_end + 1;
        else                p = end;

        if (!pl.ok || should_skip(pl.path, pl.path_len)) continue;

        if (ex_hi <= pl.start || ex_lo >= pl.end)
        {
            if (!append_region(out, (void *)pl.start,
                               (size_t)(pl.end - pl.start), pl.prot))
                return APN_ERR_UNSUPPORTED_TYPE;
            continue;
        }

        if (pl.start < ex_lo)
        {
            unsigned long pre_end = (ex_lo < pl.end) ? ex_lo : pl.end;
            if (!append_region(out, (void *)pl.start,
                               (size_t)(pre_end - pl.start), pl.prot))
                return APN_ERR_UNSUPPORTED_TYPE;
        }

        if (ex_hi < pl.end)
        {
            unsigned long post_start = (ex_hi > pl.start) ? ex_hi : pl.start;
            if (!append_region(out, (void *)post_start,
                               (size_t)(pl.end - post_start), pl.prot))
                return APN_ERR_UNSUPPORTED_TYPE;
        }
    }

    LOG_INFO("region_track_exclude: %zu fragments (excluded %p-%p)",
             out->count, exclude_start, exclude_end);
    return APN_OK;
}
