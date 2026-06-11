#ifndef APN_RELOCATOR_H
#define APN_RELOCATOR_H

#include "elf_parser.h"
#include "mapper.h"
#include "../common/types.h"
#include "../common/errors.h"

apn_error_t relocator_apply(const mapped_elf_t *mapped, const parsed_elf_t *parsed);

#endif
