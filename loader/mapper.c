#include "mapper.h"
#include "../common/log.h"
#include "../common/syscall_raw.h"

#include <string.h>
#include <sys/mman.h>

#define PAGE_SIZE 4096UL

#define PAGE_DOWN(x) ((x) & ~(PAGE_SIZE - 1))

#define PAGE_UP(x)   (((x) + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1))

static int pf_to_prot(u32 p_flags)
{
    int prot = 0;
    if (p_flags & PF_R) prot |= PROT_READ;
    if (p_flags & PF_W) prot |= PROT_WRITE;
    if (p_flags & PF_X) prot |= PROT_EXEC;
    return prot;
}

static size_t compute_total_span(const parsed_elf_t *parsed)
{
    u64 min_vaddr = (u64)-1;
    u64 max_vaddr = 0;

    for (u16 i = 0; i < parsed->phnum; i++)
    {
        const Elf64_Phdr *ph = &parsed->phdrs[i];
        if (ph->p_type != PT_LOAD) continue;

        u64 start = PAGE_DOWN(ph->p_vaddr);
        u64 end   = PAGE_UP(ph->p_vaddr + ph->p_memsz);

        if (start < min_vaddr) min_vaddr = start;
        if (end   > max_vaddr) max_vaddr = end;
    }

    if (min_vaddr == (u64)-1) return 0;
    return (size_t)(max_vaddr - min_vaddr);
}

static apn_error_t map_one_segment(const Elf64_Phdr *ph,
                                   const byte_t *elf_buf,
                                   size_t elf_size,
                                   void *base,
                                   u16 et_type,
                                   mapped_segment_t *out)
{
    u64    vaddr   = ph->p_vaddr;
    u64    offset  = ph->p_offset;
    size_t memsz   = ph->p_memsz;
    size_t filesz  = ph->p_filesz;

    if (offset > elf_size || filesz > elf_size - offset)
    {
        LOG_ERR("segment data out of bounds: offset=%lu filesz=%zu elf_size=%zu",
                (unsigned long)offset, filesz, elf_size);
        return APN_ERR_TRUNCATED;
    }

    u64    page_offset_in_seg = vaddr & (PAGE_SIZE - 1);
    u64    aligned_vaddr      = PAGE_DOWN(vaddr);
    size_t aligned_size       = PAGE_UP(memsz + page_offset_in_seg);

    void *target;
    int   map_flags = MAP_PRIVATE | MAP_ANONYMOUS;

    if (et_type == ET_EXEC)
    {
        target = (void *)aligned_vaddr;

        map_flags |= MAP_FIXED_NOREPLACE;
    }
    else
    {
        target = (byte_t *)base + aligned_vaddr;

        map_flags |= MAP_FIXED;
    }

    void *mapped = sys_mmap(target, aligned_size,
                            PROT_READ | PROT_WRITE,
                            map_flags, -1, 0);
    if (APN_IS_ERR(mapped))
    {
        LOG_ERR("sys_mmap failed: target=%p size=%zu errno=%ld",
                target, aligned_size, -(long)mapped);
        return APN_ERR_MAP_FAILED;
    }

    byte_t *data_dst = (byte_t *)mapped + page_offset_in_seg;
    memcpy(data_dst, elf_buf + offset, filesz);

    int final_prot = pf_to_prot(ph->p_flags);
    if (sys_mprotect(mapped, aligned_size, final_prot) < 0)
    {
        LOG_ERR("sys_mprotect failed: addr=%p size=%zu prot=0x%x",
                mapped, aligned_size, final_prot);
        sys_munmap(mapped, aligned_size);
        return APN_ERR_MAP_FAILED;
    }

    out->addr = mapped;
    out->size = aligned_size;
    out->prot = final_prot;

    LOG_INFO("mapped segment: addr=%p size=%zu prot=0x%x",
             mapped, aligned_size, final_prot);

    return APN_OK;
}

apn_error_t mapper_map_segments(const parsed_elf_t *parsed, mapped_elf_t *out)
{
    if (parsed == NULL || out == NULL)
    {
        return APN_ERR_INVALID_ARG;
    }

    out->base          = NULL;
    out->total_size    = 0;
    out->segment_count = 0;
    out->entry         = parsed->entry;

    size_t pt_load_count = 0;
    for (u16 i = 0; i < parsed->phnum; i++)
    {
        if (parsed->phdrs[i].p_type == PT_LOAD) pt_load_count++;
    }

    if (pt_load_count == 0)
    {
        LOG_ERR("no PT_LOAD segments");
        return APN_ERR_MALFORMED;
    }
    if (pt_load_count > APN_MAPPER_MAX_SEGMENTS)
    {
        LOG_ERR("too many PT_LOAD segments: %zu > %d",
                pt_load_count, APN_MAPPER_MAX_SEGMENTS);
        return APN_ERR_UNSUPPORTED_TYPE;
    }

    if (parsed->type == ET_DYN)
    {
        size_t total = compute_total_span(parsed);
        void *base = sys_mmap(NULL, total,
                              PROT_NONE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (APN_IS_ERR(base))
        {
            LOG_ERR("reservation sys_mmap failed: size=%zu errno=%ld",
                    total, -(long)base);
            return APN_ERR_MAP_FAILED;
        }
        out->base       = base;
        out->total_size = total;
        out->entry      = (u64)((byte_t *)base + parsed->entry);
        LOG_INFO("reserved ET_DYN base: %p size=%zu", base, total);
    }

    for (u16 i = 0; i < parsed->phnum; i++)
    {
        const Elf64_Phdr *ph = &parsed->phdrs[i];
        if (ph->p_type != PT_LOAD) continue;

        apn_error_t ret = map_one_segment(ph,
                                          parsed->buf, parsed->buf_size,
                                          out->base, parsed->type,
                                          &out->segments[out->segment_count]);
        if (ret != APN_OK)
        {

            mapper_unmap_segments(out);
            return ret;
        }
        out->segment_count++;
    }

    return APN_OK;
}

apn_error_t mapper_unmap_segments(mapped_elf_t *me)
{
    if (me == NULL) return APN_ERR_INVALID_ARG;

    for (size_t i = 0; i < me->segment_count; i++)
    {
        sys_munmap(me->segments[i].addr, me->segments[i].size);
    }

    if (me->base != NULL)
    {
        sys_munmap(me->base, me->total_size);
    }

    me->segment_count = 0;
    me->base          = NULL;
    me->total_size    = 0;

    return APN_OK;
}
