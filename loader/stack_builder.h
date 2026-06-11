#ifndef APN_STACK_BUILDER_H
#define APN_STACK_BUILDER_H

#include "elf_parser.h"
#include "mapper.h"
#include "../common/types.h"
#include "../common/errors.h"

typedef struct stack_info
{
    void  *stack_base;
    size_t stack_size;
    void  *rsp;
} stack_info_t;

apn_error_t stack_build(const mapped_elf_t *mapped,
                        const parsed_elf_t *parsed,
                        int argc,
                        char *const argv[],
                        char *const envp[],
                        stack_info_t *out);

apn_error_t stack_destroy(stack_info_t *info);

#endif
