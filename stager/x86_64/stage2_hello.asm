bits 64
default rel

%include "syscall_defs.inc"

%define SYS_write       1

section .text
global _start

_start:
    jmp short call_msg

after_msg:
    pop     rsi

    xor     eax, eax
    inc     eax
    mov     edi, eax
    xor     edx, edx
    mov     dl, msg_len
    syscall

    xor     edi, edi
    mov     dil, 99
    push    SYS_exit
    pop     rax
    syscall

call_msg:
    call    after_msg

msg:
    db      "Hello from stage 2!", 0x0a
msg_len equ $ - msg
