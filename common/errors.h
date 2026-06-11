#ifndef APN_ERRORS_H
#define APN_ERRORS_H

typedef enum apn_error
{
    APN_OK = 0,
    APN_ERR_INVALID_ARG = -1,
    APN_ERR_NOT_ELF = -2 ,
    APN_ERR_UNSUPPORTED_CLASS = -3,
    APN_ERR_UNSUPPORTED_ENDIAN = -4,
    APN_ERR_UNSUPPORTED_ARCH = -5,
    APN_ERR_UNSUPPORTED_TYPE = -6,
    APN_ERR_TRUNCATED = -7,
    APN_ERR_MALFORMED = -8,
    APN_ERR_MAP_FAILED = -9,
    APN_ERR_UNSUPPORTED_RELOC = -10,
    APN_ERR_TIMER = -11,
    APN_ERR_DYNAMIC_INTERP = -12,
} apn_error_t;

const char *apn_strerror(apn_error_t err);

#endif
