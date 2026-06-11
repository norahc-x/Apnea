#ifndef APN_LOADER_H
#define APN_LOADER_H

#include <stddef.h>

#include "../common/types.h"
#include "../common/errors.h"

apn_error_t loader_exec(const byte_t *elf_buf,
                        size_t elf_size,
                        int argc,
                        char *const argv[],
                        char *const envp[]);

#endif
