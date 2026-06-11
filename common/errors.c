#include "errors.h"

const char *apn_strerror(apn_error_t err)
{
    switch (err)
    {
        case APN_OK:                     return "success";
        case APN_ERR_INVALID_ARG:        return "invalid argument";
        case APN_ERR_NOT_ELF:            return "not an ELF file";
        case APN_ERR_UNSUPPORTED_CLASS:  return "unsupported ELF class (need ELFCLASS64)";
        case APN_ERR_UNSUPPORTED_ENDIAN: return "unsupported endianness (need ELFDATA2LSB)";
        case APN_ERR_UNSUPPORTED_ARCH:   return "unsupported architecture";
        case APN_ERR_UNSUPPORTED_TYPE:   return "unsupported ELF type (need ET_EXEC or ET_DYN)";
        case APN_ERR_TRUNCATED:          return "file truncated or buffer too small";
        case APN_ERR_MALFORMED:          return "malformed ELF header";
        case APN_ERR_MAP_FAILED:         return "mmap or mprotect failed";
        case APN_ERR_UNSUPPORTED_RELOC:  return "unsupported relocation type";
        case APN_ERR_TIMER:              return "POSIX timer or signal wait failed";
        case APN_ERR_DYNAMIC_INTERP:     return "ELF requires dynamic linker (PT_INTERP) — only statically-linked PIE is supported";
        default:                         return "unknown error";
    }
}
