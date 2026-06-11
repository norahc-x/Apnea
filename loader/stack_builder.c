#include "stack_builder.h"
#include "../common/log.h"
#include "../common/syscall_raw.h"

#include <string.h>
#include <stdint.h>
#include <sys/mman.h>
#include <elf.h>

#define APN_STACK_SIZE      (8UL * 1024UL * 1024UL)
#define APN_AUXV_RANDOM_LEN 16
#define APN_PAGE_SIZE       4096UL

#define APN_MAX_ARGS        64
#define APN_MAX_ENVS        256

static size_t count_strings(char *const arr[])
{
    if (arr == NULL) return 0;
    size_t n = 0;
    while (arr[n] != NULL) n++;
    return n;
}

static byte_t *align_down_16(byte_t *p)
{
    return (byte_t *)((uintptr_t)p & ~(uintptr_t)0xF);
}

static char *push_string(byte_t **sp, const char *s)
{
    size_t len = strlen(s) + 1;
    *sp -= len;
    memcpy(*sp, s, len);
    return (char *)(*sp);
}

static void push_u64(byte_t **sp, u64 v)
{
    *sp -= sizeof(u64);
    memcpy(*sp, &v, sizeof(u64));
}

static void push_auxv(byte_t **sp, u64 a_type, u64 a_val)
{
    Elf64_auxv_t entry;
    entry.a_type     = a_type;
    entry.a_un.a_val = a_val;
    *sp -= sizeof(entry);
    memcpy(*sp, &entry, sizeof(entry));
}

static u64 compute_at_phdr(const parsed_elf_t *parsed, void *base)
{

    for (u16 i = 0; i < parsed->phnum; i++)
    {
        if (parsed->phdrs[i].p_type == PT_PHDR)
        {
            u64 vaddr = parsed->phdrs[i].p_vaddr;
            return (u64)(uintptr_t)((byte_t *)base + vaddr);
        }
    }

    for (u16 i = 0; i < parsed->phnum; i++)
    {
        if (parsed->phdrs[i].p_type == PT_LOAD)
        {
            u64 vaddr = parsed->phdrs[i].p_vaddr + sizeof(Elf64_Ehdr);
            return (u64)(uintptr_t)((byte_t *)base + vaddr);
        }
    }

    return 0;
}

apn_error_t stack_build(const mapped_elf_t *mapped,
                        const parsed_elf_t *parsed,
                        int argc,
                        char *const argv[],
                        char *const envp[],
                        stack_info_t *out)
{
    if (mapped == NULL || parsed == NULL || argv == NULL || out == NULL)
        return APN_ERR_INVALID_ARG;
    if (argc < 1 || argc > APN_MAX_ARGS) return APN_ERR_INVALID_ARG;

    size_t envc = count_strings(envp);
    if (envc > APN_MAX_ENVS) return APN_ERR_INVALID_ARG;

    void *stack_base = sys_mmap(NULL, APN_STACK_SIZE,
                                PROT_READ | PROT_WRITE,
                                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (APN_IS_ERR(stack_base))
    {
        LOG_ERR("stack sys_mmap failed: size=%lu errno=%ld",
                APN_STACK_SIZE, -(long)stack_base);
        return APN_ERR_MAP_FAILED;
    }
    LOG_INFO("stack allocated: base=%p size=%lu", stack_base, APN_STACK_SIZE);

    byte_t *sp = (byte_t *)stack_base + APN_STACK_SIZE;

    char *env_ptrs[APN_MAX_ENVS];
    char *arg_ptrs[APN_MAX_ARGS];

    for (size_t i = 0; i < envc; i++)
    {
        env_ptrs[i] = push_string(&sp, envp[i]);
    }

    for (int i = 0; i < argc; i++)
    {
        arg_ptrs[i] = push_string(&sp, argv[i]);
    }

    sp -= APN_AUXV_RANDOM_LEN;
    {
        size_t got = 0;
        while (got < APN_AUXV_RANDOM_LEN)
        {
            ssize_t n = sys_getrandom(sp + got,
                                      APN_AUXV_RANDOM_LEN - got, 0);
            if (n < 0)
            {
                LOG_ERR("AT_RANDOM sys_getrandom failed: errno=%ld",
                        -(long)n);
                sys_munmap(stack_base, APN_STACK_SIZE);
                return APN_ERR_MAP_FAILED;
            }
            got += (size_t)n;
        }
    }
    void *at_random_addr = sp;

    sp = align_down_16(sp);

    const size_t auxc_total = 7;

    size_t fixed_bytes = sizeof(u64)
                       + sizeof(void *) * ((size_t)argc + 1)
                       + sizeof(void *) * (envc + 1)
                       + sizeof(Elf64_auxv_t) * auxc_total;

    uintptr_t target = (uintptr_t)sp - fixed_bytes;
    uintptr_t pad    = target & 0xF;
    sp -= pad;

    u64 at_phdr_addr = compute_at_phdr(parsed, mapped->base);

    push_auxv(&sp, AT_NULL, 0);

    push_auxv(&sp, AT_RANDOM, (u64)(uintptr_t)at_random_addr);
    push_auxv(&sp, AT_ENTRY,  (u64)mapped->entry);
    push_auxv(&sp, AT_PAGESZ, APN_PAGE_SIZE);
    push_auxv(&sp, AT_PHNUM,  parsed->phnum);
    push_auxv(&sp, AT_PHENT,  sizeof(Elf64_Phdr));
    push_auxv(&sp, AT_PHDR,   at_phdr_addr);

    push_u64(&sp, 0);
    for (size_t i = 0; i < envc; i++)
    {

        push_u64(&sp, (u64)(uintptr_t)env_ptrs[envc - 1 - i]);
    }

    push_u64(&sp, 0);
    for (int i = 0; i < argc; i++)
    {
        push_u64(&sp, (u64)(uintptr_t)arg_ptrs[argc - 1 - i]);
    }

    push_u64(&sp, (u64)argc);

    if (((uintptr_t)sp & 0xF) != 0)
    {
        LOG_ERR("FATAL: final RSP not 16-byte aligned: %p", sp);
        sys_munmap(stack_base, APN_STACK_SIZE);
        return APN_ERR_MAP_FAILED;
    }

    LOG_INFO("stack built: rsp=%p argc=%d envc=%zu at_phdr=0x%lx",
             sp, argc, envc, (unsigned long)at_phdr_addr);

    out->stack_base = stack_base;
    out->stack_size = APN_STACK_SIZE;
    out->rsp        = sp;

    return APN_OK;
}

apn_error_t stack_destroy(stack_info_t *info)
{
    if (info == NULL) return APN_ERR_INVALID_ARG;
    if (info->stack_base != NULL)
    {
        sys_munmap(info->stack_base, info->stack_size);
        info->stack_base = NULL;
        info->stack_size = 0;
        info->rsp        = NULL;
    }
    return APN_OK;
}
