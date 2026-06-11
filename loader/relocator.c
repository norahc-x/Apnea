#include "relocator.h"
#include "../common/log.h"
#include "../common/syscall_raw.h"

#include <stdint.h>
#include <sys/mman.h>

static const Elf64_Phdr *find_pt_dynamic(const parsed_elf_t *parsed)
{
    for (u16 i = 0; i < parsed->phnum; i++)
    {
        if (parsed->phdrs[i].p_type == PT_DYNAMIC)
            return &parsed->phdrs[i];
    }
    return NULL;
}

static const Elf64_Phdr *find_pt_gnu_relro(const parsed_elf_t *parsed)
{
    for (u16 i = 0; i < parsed->phnum; i++)
    {
        if (parsed->phdrs[i].p_type == PT_GNU_RELRO)
            return &parsed->phdrs[i];
    }
    return NULL;
}

static apn_error_t parse_dynamic(const Elf64_Dyn *dyn,
                                 size_t max_entries,
                                 u64 *out_rela_offset,
                                 u64 *out_relasz)
{
    *out_rela_offset = 0;
    *out_relasz      = 0;

    for (size_t i = 0; i < max_entries; i++)
    {
        Elf64_Sxword tag = dyn[i].d_tag;
        if (tag == DT_NULL) break;

        switch (tag)
        {
            case DT_RELA:
                *out_rela_offset = dyn[i].d_un.d_ptr;
                break;
            case DT_RELASZ:
                *out_relasz = dyn[i].d_un.d_val;
                break;
            case DT_RELAENT:
                if (dyn[i].d_un.d_val != sizeof(Elf64_Rela))
                {
                    LOG_ERR("DT_RELAENT mismatch: got %lu, expected %zu",
                            (unsigned long)dyn[i].d_un.d_val,
                            sizeof(Elf64_Rela));
                    return APN_ERR_MALFORMED;
                }
                break;
            default:

                break;
        }
    }
    return APN_OK;
}

static apn_error_t apply_one_rela(const Elf64_Rela *rela, void *base)
{
    u64 r_type = ELF64_R_TYPE(rela->r_info);

    if (r_type == R_X86_64_RELATIVE)
    {

        uintptr_t *target = (uintptr_t *)((byte_t *)base + rela->r_offset);
        *target = (uintptr_t)((byte_t *)base + rela->r_addend);
        return APN_OK;
    }

    LOG_ERR("unsupported relocation type: %lu", (unsigned long)r_type);
    return APN_ERR_UNSUPPORTED_RELOC;
}

static apn_error_t apply_relro(const mapped_elf_t *mapped,
                               const parsed_elf_t *parsed)
{
    const Elf64_Phdr *relro = find_pt_gnu_relro(parsed);
    if (relro == NULL) return APN_OK;

    u64 vaddr = relro->p_vaddr;
    u64 size  = relro->p_memsz;

    u64 page_offset   = vaddr & 0xFFF;
    u64 aligned_vaddr = vaddr & ~(u64)0xFFF;
    u64 aligned_size  = (size + page_offset + 0xFFF) & ~(u64)0xFFF;

    void *target = (byte_t *)mapped->base + aligned_vaddr;
    if (sys_mprotect(target, aligned_size, PROT_READ) < 0)
    {
        LOG_ERR("PT_GNU_RELRO sys_mprotect failed: target=%p size=%lu",
                target, (unsigned long)aligned_size);
        return APN_ERR_MAP_FAILED;
    }
    LOG_INFO("PT_GNU_RELRO: marked %p (%lu bytes) as read-only",
             target, (unsigned long)aligned_size);
    return APN_OK;
}

apn_error_t relocator_apply(const mapped_elf_t *mapped, const parsed_elf_t *parsed)
{
    if (mapped == NULL || parsed == NULL)
        return APN_ERR_INVALID_ARG;

    if (parsed->type == ET_EXEC)
    {
        LOG_INFO("ET_EXEC: no relocations needed");
        return APN_OK;
    }

    const Elf64_Phdr *pt_dyn = find_pt_dynamic(parsed);
    if (pt_dyn == NULL)
    {
        LOG_INFO("no PT_DYNAMIC: no relocations to apply");
        return apply_relro(mapped, parsed);
    }

    const Elf64_Dyn *dyn = (const Elf64_Dyn *)((byte_t *)mapped->base + pt_dyn->p_vaddr);
    size_t max_entries   = pt_dyn->p_memsz / sizeof(Elf64_Dyn);

    u64 rela_offset = 0;
    u64 relasz      = 0;
    apn_error_t ret = parse_dynamic(dyn, max_entries, &rela_offset, &relasz);
    if (ret != APN_OK) return ret;

    if (rela_offset == 0 || relasz == 0)
    {
        LOG_INFO("no RELA table found in .dynamic: nothing to do");
        return apply_relro(mapped, parsed);
    }

    const Elf64_Rela *rela_table =
        (const Elf64_Rela *)((byte_t *)mapped->base + rela_offset);
    size_t n_relas = relasz / sizeof(Elf64_Rela);

    LOG_INFO("applying %zu relocations", n_relas);

    for (size_t i = 0; i < n_relas; i++)
    {
        ret = apply_one_rela(&rela_table[i], mapped->base);
        if (ret != APN_OK)
        {
            LOG_ERR("relocation %zu failed: %s", i, apn_strerror(ret));
            return ret;
        }
    }

    LOG_INFO("applied %zu relocations successfully", n_relas);

    return apply_relro(mapped, parsed);
}
