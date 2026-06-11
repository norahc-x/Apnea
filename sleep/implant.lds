/*
 * implant.lds — Linker script for Apnea implant (Phase 9 batch 2).
 *
 * Purpose: isolate the decrypt stub (and any other code that must remain
 * executable during sleep) into a dedicated `.decrypt_stub` section,
 * page-aligned, with start/end symbols exported.
 *
 * Usage with GNU ld (append to default link):
 *
 *   gcc -o my_implant ... -Wl,-T,sleep/implant.lds
 *
 * Or as a complement to the default script (recommended):
 *
 *   gcc -o my_implant ... -Wl,--no-warn-rwx-segments
 *
 * with:
 *
 *   SECTIONS {
 *       .decrypt_stub : ALIGN(0x1000) {
 *           __apn_decrypt_stub_start = .;
 *           *(.decrypt_stub.text)
 *           __apn_decrypt_stub_end = .;
 *       }
 *   } INSERT AFTER .text;
 *
 * The two symbols __apn_decrypt_stub_start and __apn_decrypt_stub_end let
 * the region tracker know the address range to EXCLUDE from encryption.
 *
 * NOTE: this script is NOT used by the current MVP test (test_decrypt_stub.c).
 * The decrypt stub works correctly even without it because in the test the
 * decrypt stub's code and its callees (chacha20_xor, mprotect) live in
 * file-backed pages that the region tracker already excludes by default.
 *
 * The linker script becomes essential when the entire implant is loaded
 * via loader_exec() into anonymous pages (Phase 9 batch 4): only then do
 * we need to explicitly carve out the decrypt stub from the encryption set.
 */

SECTIONS
{
    /* Page-aligned section that collects every input symbol marked with
     * __attribute__((section(".decrypt_stub.text"))) — that's where
     * decrypt_stub.S places its function. */
    .decrypt_stub : ALIGN(0x1000)
    {
        __apn_decrypt_stub_start = .;
        *(.decrypt_stub.text)
        . = ALIGN(0x1000);
        __apn_decrypt_stub_end = .;
    }
}
INSERT AFTER .text;

/* End of linker script. */
