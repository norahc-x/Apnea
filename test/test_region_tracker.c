#include "../sleep/region_tracker.h"
#include "../common/types.h"
#include "../common/errors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

static void print_region(size_t i, const region_t *r)
{
    char prot[4] = "---";
    if (r->prot & PROT_READ)  prot[0] = 'R';
    if (r->prot & PROT_WRITE) prot[1] = 'W';
    if (r->prot & PROT_EXEC)  prot[2] = 'X';

    printf("  %-3zu %-18p %-12zu  %s\n", i, r->addr, r->size, prot);
}

static int test_enumerate(void)
{
    printf("Test 1: enumerate anonymous regions\n");

    region_list_t list;
    apn_error_t ret = region_track(&list);
    if (ret != APN_OK)
    {
        printf("  [FAIL] region_track: error %d\n", ret);
        return 0;
    }

    printf("  Found %zu anonymous regions:\n", list.count);
    printf("  %-3s %-18s %-12s  %s\n", "#", "Address", "Size", "Prot");
    for (size_t i = 0; i < list.count; i++)
    {
        print_region(i, &list.regions[i]);
    }

    if (list.count == 0)
    {
        printf("  [WARN] no anonymous regions found — suspicious\n");
        return 0;
    }

    printf("  [PASS] enumerated %zu regions\n", list.count);
    return 1;
}

static int test_includes_known_mapping(void)
{
    printf("\nTest 2: include a deliberately-mmap'd anonymous region\n");

    void *mine = mmap(NULL, 4096,
                      PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mine == MAP_FAILED)
    {
        printf("  [FAIL] could not mmap test region\n");
        return 0;
    }
    printf("  Mapped 4096 byte at %p\n", mine);

    *(volatile int *)mine = 0xCAFEBABE;

    region_list_t list;
    apn_error_t ret = region_track(&list);
    if (ret != APN_OK)
    {
        printf("  [FAIL] region_track: error %d\n", ret);
        munmap(mine, 4096);
        return 0;
    }

    int found = 0;
    for (size_t i = 0; i < list.count; i++)
    {
        if (list.regions[i].addr == mine)
        {
            found = 1;
            printf("  Found at index %zu: addr=%p size=%zu prot=0x%x\n",
                   i, list.regions[i].addr, list.regions[i].size,
                   list.regions[i].prot);
            break;
        }
    }

    munmap(mine, 4096);

    if (found)
    {
        printf("  [PASS] our region is tracked\n");
        return 1;
    }
    else
    {
        printf("  [FAIL] our region was NOT in the tracked list\n");
        return 0;
    }
}

int main(void)
{
    int all_pass = 1;
    all_pass &= test_enumerate();
    all_pass &= test_includes_known_mapping();

    printf("\n=================================\n");
    printf("Result: %s\n", all_pass ? "ALL TESTS PASS" : "SOME TESTS FAILED");
    printf("=================================\n");

    return all_pass ? 0 : 1;
}
