bits 64

default rel

%include "syscall_defs.inc"

section .text

global _start

_start:
    xor edi, edi

    xor esi, esi
    mov sil, 1
    shl rsi, 16

    push PROT_RW
    pop rdx

    push MAP_PRIV_ANON
    pop r10

    push MMAP_NO_FD
    pop r8

    xor r9d, r9d

    push SYS_mmap
    pop rax
    syscall

    mov r12, rax

    mov     rbx, r12

.read_loop:
    xor     edi, edi
    mov     rsi, rbx
    xor     edx, edx
    mov     dx, 0xffff
    xor     eax, eax
    syscall

    test    rax, rax
    jle     .read_done
    add     rbx, rax
    jmp     .read_loop

.read_done:

    mov     rdi, r12
    xor     esi, esi
    mov     sil, 1
    shl     rsi, 16

    push    PROT_RX
    pop     rdx

    push    SYS_mprotect
    pop     rax
    syscall

    jmp     r12
