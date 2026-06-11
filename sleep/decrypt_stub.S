.intel_syntax noprefix

.section .decrypt_stub.text, "ax", @progbits

.global apn_decrypt_stub_run
.type   apn_decrypt_stub_run, @function

apn_decrypt_stub_run:

    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15

    mov     r12, rdi
    mov     r13, rsi
    mov     r14, rdx
    mov     r15, rcx

.Lloop:
    test    r13, r13
    jz      .Ldone

    mov     rdi, [r12 + 0]
    mov     rsi, [r12 + 8]
    mov     edx, 3
    call    mprotect@PLT
    test    eax, eax
    js      .Lfail

    mov     rdi, r14
    mov     rsi, r15
    xor     edx, edx
    mov     rcx, [r12 + 0]
    mov     r8,  [r12 + 8]
    call    chacha20_xor@PLT

    mov     rdi, [r12 + 0]
    mov     rsi, [r12 + 8]
    mov     edx, [r12 + 16]
    call    mprotect@PLT
    test    eax, eax
    js      .Lfail

    add     r12, 24
    dec     r13
    jmp     .Lloop

.Ldone:
    xor     eax, eax
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

.Lfail:
    mov     eax, -9
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

.section .note.GNU-stack,"",@progbits
