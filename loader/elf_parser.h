#ifndef APN_ELF_PARSER_H
#define APN_ELF_PARSER_H


#include <elf.h>
#include <stddef.h>

#include "../common/types.h"
#include "../common/errors.h"
typedef struct parsed_elf
{



    const byte_t *buf;
    size_t   buf_size;



    u16 type;
    u16 machine;
    u64 entry;



    const Elf64_Phdr *phdrs;

    u16               phnum;

} parsed_elf_t;


apn_error_t elf_parse(const byte_t *buf, size_t, parsed_elf_t *out);

const char *elf_phdr_type_str(u32 p_type);


#endif
