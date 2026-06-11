#include "elf_parser.h"
#include "../common/log.h"

#include <string.h>

const char *elf_phdr_type_str(u32 p_type)
{
    switch (p_type)
    {
        case PT_NULL:         return "PT_NULL";
        case PT_LOAD:         return "PT_LOAD";
        case PT_DYNAMIC:      return "PT_DYNAMIC";
        case PT_INTERP:       return "PT_INTERP";
        case PT_NOTE:         return "PT_NOTE";
        case PT_PHDR:         return "PT_PHDR";
        case PT_TLS:          return "PT_TLS";
        case PT_GNU_EH_FRAME: return "PT_GNU_EH_FRAME";
        case PT_GNU_STACK:    return "PT_GNU_STACK";
        case PT_GNU_RELRO:    return "PT_GNU_RELRO";
        case PT_GNU_PROPERTY: return "PT_GNU_PROPERTY";
        default:              return "PT_UNKNOWN";
    }
}

apn_error_t elf_parse(const byte_t *buf, size_t buf_size, parsed_elf_t *out)
{

    if (buf == NULL || out == NULL)
    {
        return APN_ERR_INVALID_ARG;
    }

    if (buf_size < sizeof(Elf64_Ehdr))
    {
        LOG_ERR("buffer too small: %zu < %zu (Elf64_Ehdr)",
                buf_size, sizeof(Elf64_Ehdr));
        return APN_ERR_TRUNCATED;
    }

    const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *)buf;

    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0)
    {
        LOG_ERR("not an ELF file: bad magic bytes");
        return APN_ERR_NOT_ELF;
    }

    if (ehdr->e_ident[EI_CLASS] != ELFCLASS64)
    {
        LOG_ERR("unsupported class: %u (need ELFCLASS64=%u)",
                ehdr->e_ident[EI_CLASS], ELFCLASS64);
        return APN_ERR_UNSUPPORTED_CLASS;
    }

    if (ehdr->e_ident[EI_DATA] != ELFDATA2LSB)
    {
        LOG_ERR("unsupported endian: %u (need ELFDATA2LSB=%u)",
                ehdr->e_ident[EI_DATA], ELFDATA2LSB);
        return APN_ERR_UNSUPPORTED_ENDIAN;
    }

    if (ehdr->e_machine != EM_X86_64 && ehdr->e_machine != EM_AARCH64)
    {
        LOG_ERR("unsupported machine: %u", ehdr->e_machine);
        return APN_ERR_UNSUPPORTED_ARCH;
    }

    if (ehdr->e_type != ET_EXEC && ehdr->e_type != ET_DYN)
    {
        LOG_ERR("unsupported type: %u (need ET_EXEC or ET_DYN)", ehdr->e_type);
        return APN_ERR_UNSUPPORTED_TYPE;
    }

    if (ehdr->e_ehsize != sizeof(Elf64_Ehdr) ||
        ehdr->e_phentsize != sizeof(Elf64_Phdr))
    {
        LOG_ERR("malformed: e_ehsize=%u e_phentsize=%u",
                ehdr->e_ehsize, ehdr->e_phentsize);
        return APN_ERR_MALFORMED;
    }

    size_t phdrs_total_size = (size_t)ehdr->e_phnum * sizeof(Elf64_Phdr);
    if (ehdr->e_phoff > buf_size ||
        phdrs_total_size > buf_size - ehdr->e_phoff)
    {
        LOG_ERR("phdr table out of bounds: phoff=%lu phnum=%u",
                (unsigned long)ehdr->e_phoff, ehdr->e_phnum);
        return APN_ERR_TRUNCATED;
    }

    out->buf      = buf;
    out->buf_size = buf_size;
    out->type     = ehdr->e_type;
    out->machine  = ehdr->e_machine;
    out->entry    = ehdr->e_entry;
    out->phdrs    = (const Elf64_Phdr *)(buf + ehdr->e_phoff);
    out->phnum    = ehdr->e_phnum;

    for (u16 i = 0; i < out->phnum; i++)
    {
        if (out->phdrs[i].p_type == PT_INTERP)
        {
            LOG_ERR("ELF requires dynamic linker (PT_INTERP at phdr #%u)", i);
            return APN_ERR_DYNAMIC_INTERP;
        }
    }

    LOG_INFO("ELF parsed: type=%u machine=%u phnum=%u entry=0x%lx",
             out->type, out->machine, out->phnum, (unsigned long)out->entry);

    return APN_OK;
}
