#ifndef APN_LOG_H
#define APN_LOG_H

#ifdef DEBUG

#include <stdio.h>

#define LOG_DEBUG(...) \
    do { \
        fprintf(stderr, "[DEBUG] %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
    } while (0)

#define LOG_INFO(...) \
    do { \
        fprintf(stderr, "[INFO ] %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
    } while (0)

#define LOG_WARN(...) \
    do { \
        fprintf(stderr, "[WARN ] %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
    } while (0)

#define LOG_ERR(...) \
    do { \
        fprintf(stderr, "[ERR  ] %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
    } while (0)

#else

#define LOG_DEBUG(...) ((void)0)
#define LOG_INFO(...)  ((void)0)
#define LOG_WARN(...)  ((void)0)
#define LOG_ERR(...)   ((void)0)

_Static_assert(1, "apn_log: release-mode no-op stub");

#endif

#endif
