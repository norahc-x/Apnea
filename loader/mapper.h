#ifndef APN_MAPPER_H
#define APN_MAPPER_H

#include <stddef.h>
#include <sys/mman.h>

#include "elf_parser.h"
#include "../common/types.h"
#include "../common/errors.h"

#define APN_MAPPER_MAX_SEGMENTS 16

typedef struct mapped_segment
{
    void  *addr;
    size_t size;
    int    prot;
} mapped_segment_t;

typedef struct mapped_elf
{
    void  *base;
    size_t total_size;
    mapped_segment_t segments[APN_MAPPER_MAX_SEGMENTS];
    size_t segment_count;
    u64    entry;
} mapped_elf_t;

apn_error_t mapper_map_segments(const parsed_elf_t *parsed, mapped_elf_t *out);

apn_error_t mapper_unmap_segments(mapped_elf_t *me);

#endif
