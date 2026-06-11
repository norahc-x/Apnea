#ifndef APN_REGION_TRACKER_H
#define APN_REGION_TRACKER_H

#include <stddef.h>

#include "../common/types.h"
#include "../common/errors.h"

#define APN_REGION_MAX 64

typedef struct region
{
    void  *addr;
    size_t size;
    int    prot;
} region_t;

typedef struct region_list
{
    region_t regions[APN_REGION_MAX];
    size_t   count;
} region_list_t;

apn_error_t region_track(region_list_t *out);

apn_error_t region_track_exclude(region_list_t *out,
                                 const void *exclude_start,
                                 const void *exclude_end);

#endif
