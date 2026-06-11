.intel_syntax noprefix
.text
.global apn_jump_to_entry

apn_jump_to_entry:
    mov rsp, rdi
    xor rdx, rdx
    jmp rsi
