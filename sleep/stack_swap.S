.intel_syntax noprefix
.section .decrypt_stub.text, "ax", @progbits

.global apn_full_cycle_stub_entry
.type apn_full_cycle_stub_entry, @function

apn_full_cycle_stub_entry:
    push    rbx
    mov     rbx, rsp

    mov     rsp, rdi

    mov     rdi, rsi
    mov     rsi, rdx
    mov     rdx, rcx
    mov     rcx, r8
    mov     r8,  r9

    call    apn_full_cycle_stub_inner

    mov     rsp, rbx
    pop     rbx
    ret

.section .note.GNU-stack,"",@progbits
