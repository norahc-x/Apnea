#ifndef APN_ENTRY_X64_H
#define APN_ENTRY_X64_H

void apn_jump_to_entry(void *rsp, void *entry) __attribute__((noreturn));

#endif
