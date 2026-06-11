# Apnea

> Linux fileless ELF loader with full-memory sleep obfuscation. x86-64.

Apnea is a research-grade Linux implant focused on three components:

1. **Stager** — 84-byte position-independent shellcode that bootstraps a payload from a file descriptor into anonymous memory. Null-free, no libc, two-phase mapping (RW → mprotect RX, never RWX).
2. **Userland-exec Loader** — Loads arbitrary statically-linked ELF binaries (`ET_EXEC` and static PIE) into anonymous memory and transfers execution. Never calls `execve`/`execveat`/`fexecve`. Leaves no `/proc/PID/exe` artefact pointing to the payload.
3. **Sleep Obfuscation Engine** — Encrypts the implant's own pages (`.text` + `.rodata` + `.data` + `.bss` + `[heap]` + anonymous regions) with ChaCha20 during sleep windows, flips them to `PROT_NONE`, sleeps via raw `nanosleep`, and restores everything on wake.

## Why Apnea

Sleep obfuscation has rich prior art on Windows: Ekko (MDSec), Cronos, Foliage, DeathSleep. On Linux the only published reference is [Pendulum](https://github.com/kyleavery/pendulum) by Kyle Avery — an elegant ~150 LoC engine that encrypts only `.text` with RC4 and a hardcoded key. Apnea extends every dimension:

| Dimension | Pendulum | Apnea |
|---|---|---|
| Encrypted surface | `.text` only | text + rodata + data + bss + heap + anonymous regions |
| Cipher | RC4 (deprecated, cache-timing leaks) | ChaCha20 (RFC 8439, constant-time, no lookup tables) |
| Key | hardcoded `"abcd1234abcd1234"` | fresh 256-bit per cycle via `getrandom(2)` |
| Nonce | N/A (RC4 stateful) | fresh 96-bit per cycle |
| Syscall path | libc (PLT entries for `mprotect`, `sem_*`, `timer_create`, ...) | raw `sys_*` wrappers — zero PLT for the implant's syscall pipeline |
| TLS / rseq handling | none | unregister before encrypt, re-register on wake (multi-size fallback for glibc/kernel mismatch) |
| Stack during sleep | runs on user stack | dedicated `stub_stack` in a separate mmap |
| Wake skeleton | mixed with normal `.text` | isolated `.decrypt_stub.text` section via linker script |
| Stack canary in stub | (would crash on glibc 2.35+) | `no_stack_protector` attribute on stub functions |

The deltas above are not cosmetic — each one is the result of a specific Linux kernel/glibc behaviour that a naïve Windows port doesn't anticipate.

## Quick start

```bash
git clone https://github.com/norahc-x/apnea
cd apnea
make all

# Standalone sleeper (file-backed binary → only [heap] gets encrypted)
./test/payloads/sleeper

# Via the loader (PT_LOADs are anonymous → full implant image encrypted)
./test/test_loader ./test/payloads/sleeper
```

## PoC evidence

`test/vm/poc_capture.sh` runs the sleeper through the loader, snapshots `/proc/PID/maps` and gdb byte dumps in three time windows (PRE / MID / POST), and prints a paper-ready evidence summary:

![PoC evidence — Ubuntu 22.04, glibc 2.35, kernel 6.8 HWE](assets/poc_evidence.png)

Key numbers on Ubuntu 22.04:

- **7 anonymous regions encrypted** during the sleep window (sleeper text + rodata + data/bss + `[heap]` + 3 libc-internal anonymous regions), ~2 MB total.
- Permissions cycle through `R+X / R / RW → PROT_NONE → restored to the original perm` for every encrypted region.
- Raw memory at `_init` (0x401000) read via `gdb`/ptrace:
  - PRE: `f3 0f 1e fa 48 83 ec 08 ...` (`endbr64` + `sub rsp, 8`, valid Intel CET-protected prologue)
  - MID: `cb 5b 75 0f df 0e 45 84 ...` (ChaCha20 ciphertext)
  - POST: identical to PRE byte-for-byte (encryption is symmetric)
- ChaCha20 constants are absent from process memory during sleep because the containing `.rodata` page is encrypted too.

## Architecture

```mermaid
flowchart TD
    input["File or pipe"] --> stager["Stager<br/>84-byte x86-64 NASM shellcode<br/>mmap RW -> read -> mprotect RX -> jmp"]
    stager --> loader["Userland-exec loader<br/>ELF parser + mapper + relocator<br/>stack builder + entry transfer"]
    loader --> payload["Static payload<br/>_start -> main -> apn_sleep_cycle_self"]
    payload --> sleep["Sleep obfuscation engine<br/>ChaCha20 encrypts image + heap + anonymous regions<br/>mprotect PROT_NONE during sleep"]
    sleep --> stub[".decrypt_stub.text<br/>stack_swap.S<br/>apn_full_cycle_stub<br/>chacha20_xor_stub"]
    stub --> payload

    classDef boundary fill:#111827,stroke:#64748b,color:#f8fafc;
    classDef active fill:#0f766e,stroke:#2dd4bf,color:#ecfeff;
    classDef stub fill:#7c2d12,stroke:#fb923c,color:#fff7ed;
    class input,stager,loader,payload boundary;
    class sleep active;
    class stub stub;
```

## Limitations

- **x86-64 only.** aarch64 support is scoped in the headers but `#error`'d at compile time.
- **Statically-linked payloads only.** Binaries with `PT_INTERP` (= require `ld-linux.so`) are rejected by the parser. Implementing a userspace dynamic linker is out of scope — most modern Linux C2 implants (Sliver, Mythic Poseidon, msfvenom output) are statically-linked by default, so this rarely matters in practice.
- **No transport layer.** Apnea is C2-agnostic. The implant exposes a callback interface (`interface/dispatch.h` — TBD) that a C2 framework can consume.
- **The decrypt stub cannot call libc.** Any function placed in `.decrypt_stub.text` must be self-contained (no libc calls, no `__builtin_memcpy` for sizes that compile to `memcpy@plt`, no stack canary). This restricts what the wake skeleton can do.

## Legal

For authorized security testing, security research, and educational use only. Always test in isolated VMs you own. Unauthorized use against systems you do not own is illegal under computer fraud laws in virtually every jurisdiction.

## References

- [Ekko](https://github.com/Cracked5pider/Ekko) — Peter Winter-Smith / MDSec, the canonical Windows timer-based sleep obfuscation PoC
- [DeathSleep](https://github.com/janoglezcampos/DeathSleep), [Cronos](https://github.com/Idov31/Cronos), [Foliage](https://github.com/SecIdiot/FOLIAGE) — Windows sleep obfuscation lineage
- [Pendulum](https://github.com/kyleavery/pendulum) — Kyle Avery, the only prior Linux open-source reference
- [grugq's "ul_exec"](https://grugq.github.io/) — foundational userland-exec paper
- [RFC 8439](https://datatracker.ietf.org/doc/html/rfc8439) — ChaCha20-Poly1305 (Apnea uses only the ChaCha20 part)
