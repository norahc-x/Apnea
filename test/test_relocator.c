#include "../loader/elf_parser.h"
#include "../loader/mapper.h"
#include "../loader/relocator.h"
#include "../common/types.h"
#include "../common/errors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <elf.h>
#include <stdint.h>

static void print_segments(const mapped_elf_t *me)
{
    printf("\nMapped segments:\n");
    printf("  %-3s %-18s %-12s %s\n", "#", "Address", "Size", "Prot");
    for (size_t i = 0; i < me->segment_count; i++)
    {
        const mapped_segment_t *s = &me->segments[i];
        char prot[4] = "---";
        if (s->prot & PROT_READ)  prot[0] = 'R';
        if (s->prot & PROT_WRITE) prot[1] = 'W';
        if (s->prot & PROT_EXEC)  prot[2] = 'X';
        printf("  %-3zu %-18p 0x%010zx %s\n", i, s->addr, s->size, prot);
    }
}

static void print_rela_summary(const parsed_elf_t *p, const mapped_elf_t *m)
{

    const Elf64_Phdr *pt_dyn = NULL;
    for (u16 i = 0; i < p->phnum; i++)
    {
        if (p->phdrs[i].p_type == PT_DYNAMIC)
        {
            pt_dyn = &p->phdrs[i];
            break;
        }
    }

    if (pt_dyn == NULL)
    {
        printf("\n(no PT_DYNAMIC — no relocations to summarize)\n");
        return;
    }

    const Elf64_Dyn *dyn = (const Elf64_Dyn *)((byte_t *)m->base + pt_dyn->p_vaddr);
    size_t max_entries = pt_dyn->p_memsz / sizeof(Elf64_Dyn);
    u64 rela_off = 0, rela_sz = 0;

    for (size_t i = 0; i < max_entries; i++)
    {
        if (dyn[i].d_tag == DT_NULL) break;
        if (dyn[i].d_tag == DT_RELA)   rela_off = dyn[i].d_un.d_ptr;
        if (dyn[i].d_tag == DT_RELASZ) rela_sz  = dyn[i].d_un.d_val;
    }

    if (rela_off == 0 || rela_sz == 0)
    {
        printf("\n(no DT_RELA in .dynamic)\n");
        return;
    }

    const Elf64_Rela *rela_table =
        (const Elf64_Rela *)((byte_t *)m->base + rela_off);
    size_t n = rela_sz / sizeof(Elf64_Rela);

    printf("\nRelocation table (%zu entries):\n", n);
    printf("  %-4s %-22s %-22s %-22s %s\n",
           "#", "r_offset", "r_addend", "target (=base+offset)", "type");

    size_t shown = 0;
    for (size_t i = 0; i < n; i++)
    {
        u64 r_type = ELF64_R_TYPE(rela_table[i].r_info);
        const char *type_str;
        switch (r_type)
        {
            case R_X86_64_RELATIVE: type_str = "RELATIVE";  break;
            case R_X86_64_64:        type_str = "64";        break;
            case R_X86_64_GLOB_DAT:  type_str = "GLOB_DAT";  break;
            case R_X86_64_JUMP_SLOT: type_str = "JUMP_SLOT"; break;
            case R_X86_64_COPY:      type_str = "COPY";      break;
            default:                 type_str = "OTHER";     break;
        }
        void *target = (byte_t *)m->base + rela_table[i].r_offset;

        if (shown < 12)
        {
            printf("  %-4zu 0x%016lx     0x%016lx     %-22p %s\n",
                   i,
                   (unsigned long)rela_table[i].r_offset,
                   (unsigned long)rela_table[i].r_addend,
                   target,
                   type_str);
            shown++;
        }
    }
    if (n > 12)
        printf("  ... (%zu more entries omitted)\n", n - 12);
}

static void verify_relative_sample(const mapped_elf_t *m,
                                   const parsed_elf_t *p)
{

    const Elf64_Phdr *pt_dyn = NULL;
    for (u16 i = 0; i < p->phnum; i++)
    {
        if (p->phdrs[i].p_type == PT_DYNAMIC)
        {
            pt_dyn = &p->phdrs[i];
            break;
        }
    }
    if (pt_dyn == NULL) return;

    const Elf64_Dyn *dyn = (const Elf64_Dyn *)((byte_t *)m->base + pt_dyn->p_vaddr);
    size_t max_entries = pt_dyn->p_memsz / sizeof(Elf64_Dyn);
    u64 rela_off = 0, rela_sz = 0;

    for (size_t i = 0; i < max_entries; i++)
    {
        if (dyn[i].d_tag == DT_NULL) break;
        if (dyn[i].d_tag == DT_RELA)   rela_off = dyn[i].d_un.d_ptr;
        if (dyn[i].d_tag == DT_RELASZ) rela_sz  = dyn[i].d_un.d_val;
    }
    if (rela_off == 0 || rela_sz == 0) return;

    const Elf64_Rela *rela_table =
        (const Elf64_Rela *)((byte_t *)m->base + rela_off);
    size_t n = rela_sz / sizeof(Elf64_Rela);

    for (size_t i = 0; i < n; i++)
    {
        if (ELF64_R_TYPE(rela_table[i].r_info) != R_X86_64_RELATIVE) continue;

        u64 r_off = rela_table[i].r_offset;
        u64 r_add = rela_table[i].r_addend;

        uintptr_t *target = (uintptr_t *)((byte_t *)m->base + r_off);
        uintptr_t expected = (uintptr_t)((byte_t *)m->base + r_add);

        printf("\nSample R_X86_64_RELATIVE check (entry #%zu):\n", i);
        printf("  base       = %p\n", m->base);
        printf("  r_offset   = 0x%lx\n", (unsigned long)r_off);
        printf("  r_addend   = 0x%lx\n", (unsigned long)r_add);
        printf("  target ptr = %p\n", (void *)target);
        printf("  read value = 0x%lx\n", (unsigned long)*target);
        printf("  expected   = 0x%lx\n", (unsigned long)expected);
        printf("  match      = %s\n", (*target == expected) ? "YES" : "NO");
        return;
    }
    printf("\n(no R_X86_64_RELATIVE entries found to verify)\n");
}

int main(int argc, char **argv)
{
    if (argc != 2)
    {
        fprintf(stderr, "Usage: %s <elf-file>\n", argv[0]);
        return EXIT_FAILURE;
    }
    const char *path = argv[1];

    int fd = open(path, O_RDONLY);
    if (fd < 0)
    {
        fprintf(stderr, "open(%s): %s\n", path, strerror(errno));
        return EXIT_FAILURE;
    }
    struct stat st;
    if (fstat(fd, &st) < 0)
    {
        fprintf(stderr, "fstat: %s\n", strerror(errno));
        close(fd);
        return EXIT_FAILURE;
    }
    size_t size = (size_t)st.st_size;
    byte_t *buf = malloc(size);
    if (buf == NULL)
    {
        fprintf(stderr, "malloc failed\n");
        close(fd);
        return EXIT_FAILURE;
    }
    size_t total = 0;
    while (total < size)
    {
        ssize_t n = read(fd, buf + total, size - total);
        if (n <= 0)
        {
            fprintf(stderr, "read: %s\n", strerror(errno));
            free(buf);
            close(fd);
            return EXIT_FAILURE;
        }
        total += (size_t)n;
    }
    close(fd);

    parsed_elf_t parsed;
    apn_error_t ret = elf_parse(buf, size, &parsed);
    if (ret != APN_OK)
    {
        fprintf(stderr, "elf_parse: %s (%d)\n", apn_strerror(ret), ret);
        free(buf);
        return EXIT_FAILURE;
    }

    mapped_elf_t mapped;
    ret = mapper_map_segments(&parsed, &mapped);
    if (ret != APN_OK)
    {
        fprintf(stderr, "mapper_map_segments: %s (%d)\n", apn_strerror(ret), ret);
        free(buf);
        return EXIT_FAILURE;
    }

    ret = relocator_apply(&mapped, &parsed);
    if (ret != APN_OK)
    {
        fprintf(stderr, "relocator_apply: %s (%d)\n", apn_strerror(ret), ret);
        mapper_unmap_segments(&mapped);
        free(buf);
        return EXIT_FAILURE;
    }

    printf("File:  %s\n", path);
    printf("Type:  %s\n", parsed.type == ET_EXEC ? "ET_EXEC" : "ET_DYN");
    printf("Base:  %p\n", mapped.base);
    printf("Entry: 0x%lx\n", (unsigned long)mapped.entry);

    print_segments(&mapped);
    print_rela_summary(&parsed, &mapped);
    verify_relative_sample(&mapped, &parsed);

    mapper_unmap_segments(&mapped);
    free(buf);
    return EXIT_SUCCESS;
}
