#include "loader.h"
#include "elf_parser.h"
#include "mapper.h"
#include "relocator.h"
#include "stack_builder.h"
#include "entry_x64.h"
#include "../common/log.h"
#include "../common/syscall_raw.h"

#include <stddef.h>
#include <stdint.h>

extern const ptrdiff_t   __rseq_offset __attribute__((weak));
extern const unsigned int __rseq_size  __attribute__((weak));

apn_error_t loader_exec(const byte_t *elf_buf,
                        size_t elf_size,
                        int argc,
                        char *const argv[],
                        char *const envp[])
{
    if (elf_buf == NULL || argv == NULL)
        return APN_ERR_INVALID_ARG;

    apn_error_t ret;

    parsed_elf_t parsed;
    ret = elf_parse(elf_buf, elf_size, &parsed);
    if (ret != APN_OK)
    {
        LOG_ERR("loader_exec: elf_parse failed: %s", apn_strerror(ret));
        return ret;
    }

    mapped_elf_t mapped;
    ret = mapper_map_segments(&parsed, &mapped);
    if (ret != APN_OK)
    {
        LOG_ERR("loader_exec: mapper_map_segments failed: %s", apn_strerror(ret));
        return ret;
    }

    ret = relocator_apply(&mapped, &parsed);
    if (ret != APN_OK)
    {
        LOG_ERR("loader_exec: relocator_apply failed: %s", apn_strerror(ret));
        mapper_unmap_segments(&mapped);
        return ret;
    }

    stack_info_t stack;
    ret = stack_build(&mapped, &parsed, argc, argv, envp, &stack);
    if (ret != APN_OK)
    {
        LOG_ERR("loader_exec: stack_build failed: %s", apn_strerror(ret));
        mapper_unmap_segments(&mapped);
        return ret;
    }

    if (&__rseq_size != (void *)0 && __rseq_size != 0)
    {
        unsigned long fs_base = 0;
        if (sys_arch_prctl(APN_ARCH_GET_FS, &fs_base) == 0)
        {
            void *addr = (void *)(fs_base + __rseq_offset);
            long rc = sys_rseq(addr, 32, APN_RSEQ_FLAG_UNREGISTER,
                               APN_RSEQ_SIG);
            if (rc != 0)
                rc = sys_rseq(addr, 64, APN_RSEQ_FLAG_UNREGISTER,
                              APN_RSEQ_SIG);
            if (rc != 0 && __rseq_size != 32 && __rseq_size != 64)
                rc = sys_rseq(addr, __rseq_size, APN_RSEQ_FLAG_UNREGISTER,
                              APN_RSEQ_SIG);
            LOG_INFO("loader_exec: rseq unregister rc=%ld addr=%p",
                     rc, addr);
        }
    }

    LOG_INFO("loader_exec: jumping to entry=%p with rsp=%p",
             (void *)(uintptr_t)mapped.entry, stack.rsp);

    apn_jump_to_entry(stack.rsp, (void *)(uintptr_t)mapped.entry);

    return APN_OK;
}
