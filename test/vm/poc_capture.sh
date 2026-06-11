#!/usr/bin/env bash

set -u

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="$REPO/poc_results"
TEST_LOADER="$REPO/test/test_loader"
SLEEPER="$REPO/test/payloads/sleeper"

if [ -t 1 ]; then
    GREEN=$'\033[1;32m'
    YELLOW=$'\033[1;33m'
    RED=$'\033[1;31m'
    BLUE=$'\033[1;34m'
    BOLD=$'\033[1m'
    NC=$'\033[0m'
else
    GREEN=''; YELLOW=''; RED=''; BLUE=''; BOLD=''; NC=''
fi

ok()       { printf '%s[OK]%s   %s\n'   "$GREEN"  "$NC" "$*"; }
info()     { printf '%s[INFO]%s %s\n'   "$BLUE"   "$NC" "$*"; }
wait_msg() { printf '%s[WAIT]%s %s\n'   "$YELLOW" "$NC" "$*"; }
err()      { printf '%s[ERR]%s  %s\n'   "$RED"    "$NC" "$*" >&2; }
banner()   { printf '\n%s════════════════════════════════════════════════════════════════%s\n' "$BOLD" "$NC"
             printf '%s  %s%s\n' "$BOLD" "$*" "$NC"
             printf '%s════════════════════════════════════════════════════════════════%s\n\n' "$BOLD" "$NC"; }

banner "APNEA SLEEP OBFUSCATION — POC CAPTURE (via loader)"

if [ ! -x "$TEST_LOADER" ]; then
    err "test_loader not built at $TEST_LOADER"
    err "Build: make tests"
    exit 1
fi
if [ ! -x "$SLEEPER" ]; then
    err "Sleeper not built at $SLEEPER"
    err "Build: make -C test/payloads sleeper"
    exit 1
fi
if ! command -v gdb >/dev/null 2>&1; then
    err "gdb not installed (needed for raw byte dumps). Install: sudo apt install gdb"
    exit 1
fi
if ! command -v readelf >/dev/null 2>&1; then
    err "readelf not installed (needed for dynamic R+E PT_LOAD lookup). Install: sudo apt install binutils"
    exit 1
fi
info "Repo:        $REPO"
info "Output dir:  $OUT"
info "Loader:      $TEST_LOADER"
info "Payload:     $SLEEPER"

info "Pre-authenticating sudo..."
sudo -v

ORIGINAL_ASLR=$(cat /proc/sys/kernel/randomize_va_space)
info "Disabling ASLR (was $ORIGINAL_ASLR, will restore on exit)"
echo 0 | sudo tee /proc/sys/kernel/randomize_va_space >/dev/null

restore_aslr() {
    info "Restoring ASLR to $ORIGINAL_ASLR"
    echo "$ORIGINAL_ASLR" | sudo tee /proc/sys/kernel/randomize_va_space >/dev/null
}
trap restore_aslr EXIT

mkdir -p "$OUT"
rm -f "$OUT"/maps_*.txt "$OUT"/bytes_*.txt "$OUT"/sleeper.log

DUMP_ADDR=$(readelf -l "$SLEEPER" 2>/dev/null \
    | grep -B1 "R E " \
    | awk '/LOAD/ {print $3; exit}')
if [ -z "$DUMP_ADDR" ]; then
    err "Could not auto-detect R+E PT_LOAD address in $SLEEPER"
    err "readelf -l output unexpected — falling back to hardcoded 0x401000"
    DUMP_ADDR="0x401000"
fi
DUMP_NBYTES=16
info "gdb dump address (auto-detected R+E PT_LOAD): $DUMP_ADDR"

check_alive() {
    local phase="$1"
    if ! kill -0 "$PID" 2>/dev/null; then
        err "Process died before $phase capture. See $OUT/sleeper.log:"
        cat "$OUT/sleeper.log" >&2
        exit 1
    fi
}

capture() {
    local phase="$1"
    check_alive "$phase"

    info "snapshot /proc/$PID/maps ..."
    sudo cat "/proc/$PID/maps" > "$OUT/maps_${phase}.txt"

    info "gdb byte dump at $DUMP_ADDR (via ptrace, bypasses PROT_NONE) ..."

    sudo gdb -batch -q -p "$PID" \
        -ex "x/${DUMP_NBYTES}bx ${DUMP_ADDR}" \
        -ex 'detach' \
        2>/dev/null \
        | grep -E '^0x[0-9a-fA-F]+.*:' \
        > "$OUT/bytes_${phase}.txt"
}

banner "PHASE 1 — LAUNCH (via test_loader → sleeper)"

info "Timeline: T=0..10 PRE (readable) → T=10..40 ENCRYPTED → T=40..50 POST (readable)"
info "Captures: PRE@5s,  MID@13s,  POST@43s"

"$TEST_LOADER" "$SLEEPER" > "$OUT/sleeper.log" 2>&1 &
PID=$!
sleep 0.5

if ! kill -0 "$PID" 2>/dev/null; then
    err "Process failed to launch. Log:"
    cat "$OUT/sleeper.log" >&2
    exit 1
fi

ok "test_loader running, PID = $PID"

banner "PHASE 2 — PRE-SLEEP CAPTURE (T~5s, READABLE)"
wait_msg "sleep 5..."
sleep 5
capture pre
PRE_NONE=$(grep -c '\-\-\-p' "$OUT/maps_pre.txt")
ok "PRE done. PROT_NONE regions: ${BOLD}${PRE_NONE}${NC}"

banner "PHASE 3 — MID-SLEEP CAPTURE (T~13s, ENCRYPTED)"
wait_msg "sleep 8 (encryption began at T=10, capturing at T=13)..."
sleep 8
capture mid
MID_NONE=$(grep -c '\-\-\-p' "$OUT/maps_mid.txt")
ok "MID done. PROT_NONE regions: ${BOLD}${MID_NONE}${NC} (was $PRE_NONE in PRE)"

banner "PHASE 4 — POST-SLEEP CAPTURE (T~43s, READABLE AGAIN)"
wait_msg "sleep 30 (waiting decrypt + entering POST window)..."
sleep 30
capture post
POST_NONE=$(grep -c '\-\-\-p' "$OUT/maps_post.txt")
ok "POST done. PROT_NONE regions: ${BOLD}${POST_NONE}${NC}"

info "Waiting for process to exit cleanly..."
wait "$PID" 2>/dev/null
EXIT_CODE=$?
if [ "$EXIT_CODE" -eq 0 ]; then
    ok "Process exited cleanly (exit 0)"
else
    err "Process exited with code $EXIT_CODE"
fi

find_region_at() {
    local target_hex="$1"
    local mapfile="$2"
    local target=$((0x$target_hex))
    local line range perm path s e sd ed

    while IFS= read -r line; do
        range=$(awk '{print $1}' <<<"$line")
        [ -z "$range" ] && continue
        perm=$(awk '{print $2}' <<<"$line")
        path=$(awk '{for(i=6;i<=NF;i++) printf "%s ",$i}' <<<"$line" | sed 's/[ \t]*$//')
        s="${range%-*}"; e="${range#*-}"
        sd=$((0x$s)); ed=$((0x$e))
        if (( sd <= target && target < ed )); then
            printf '%s|%s' "$perm" "$path"
            return
        fi
    done < "$mapfile"
    printf '?|'
}

APNEA_ENCRYPTED=0
PREEXISTING_NONE=0
while IFS= read -r line; do
    range=$(awk '{print $1}' <<<"$line")
    mid_start="${range%-*}"
    pre_info=$(find_region_at "$mid_start" "$OUT/maps_pre.txt")
    pre_p="${pre_info%%|*}"
    if [ "$pre_p" = "---p" ]; then
        PREEXISTING_NONE=$((PREEXISTING_NONE + 1))
    else
        APNEA_ENCRYPTED=$((APNEA_ENCRYPTED + 1))
    fi
done < <(grep '\-\-\-p' "$OUT/maps_mid.txt")

banner "RESULTS — SCREENSHOT EVERYTHING BELOW FOR THE PAPER"

printf '%s[1] PROT_NONE region count (the killer evidence):%s\n\n' "$BOLD" "$NC"
printf '    +---------------------+---------+--------------------------------------+\n'
printf '    | Phase               |   Count | Notes                                |\n'
printf '    +---------------------+---------+--------------------------------------+\n'
printf '    | PRE-sleep  (alive)  |   %5d | kernel baseline (libc padding etc.)  |\n' "$PRE_NONE"
printf '    | MID-sleep  (encr.)  |   %5d | = %d Apnea-encrypted + %d baseline      |\n' \
       "$MID_NONE" "$APNEA_ENCRYPTED" "$PREEXISTING_NONE"
printf '    | POST-sleep (alive)  |   %5d | back to baseline                     |\n' "$POST_NONE"
printf '    +---------------------+---------+--------------------------------------+\n\n'

printf '%s[2] Region permission changes (Apnea-caused only, pre-existing PROT_NONE filtered):%s\n\n' "$BOLD" "$NC"
printf '    %-32s  %-5s     %-5s     %-5s   %s\n' "Address range (MID)" "PRE" "MID" "POST" "Type"
printf '    %-32s  %-5s     %-5s     %-5s   %s\n' "--------------------------------" "-----" "-----" "-----" "-----------------"

while IFS= read -r line; do
    range=$(awk '{print $1}' <<<"$line")
    mid_path=$(awk '{for(i=6;i<=NF;i++) printf "%s ",$i}' <<<"$line" | sed 's/[ \t]*$//')
    mid_start="${range%-*}"

    pre_info=$(find_region_at "$mid_start" "$OUT/maps_pre.txt")
    post_info=$(find_region_at "$mid_start" "$OUT/maps_post.txt")
    pre_p="${pre_info%%|*}"
    pre_path="${pre_info#*|}"
    post_p="${post_info%%|*}"

    [ "$pre_p" = "---p" ] && continue

    effective_path="$mid_path"
    [ -z "$effective_path" ] && effective_path="$pre_path"

    if [ -n "$effective_path" ]; then
        case "$effective_path" in
            "[heap]"*)    category="[heap]" ;;
            *libc.so.*)   category="libc.so.6 (overlay)" ;;
            *ld-linux*)   category="ld-linux.so (overlay)" ;;
            *)            category="file: $(basename "$effective_path" 2>/dev/null | cut -c1-20)" ;;
        esac
    else
        start=${range%-*}
        case "$start" in
            00[0-4]*)  category="sleeper image (Apnea-mapped)" ;;
            5555*)     category="anon (test_loader brk)" ;;
            7fff*)     category="anon (libc internal)" ;;
            *)         category="anonymous" ;;
        esac
    fi

    case "$pre_p" in
        r-xp) perm_desc="R+X code" ;;
        r--p) perm_desc="R rodata/RELRO" ;;
        rw-p) perm_desc="RW data/bss" ;;
        *)    perm_desc="$pre_p" ;;
    esac

    type="$category  [$perm_desc]"
    printf '    %-32s  %-5s --> %-5s --> %-5s   %s\n' "$range" "$pre_p" "---p" "$post_p" "$type"
done < <(grep '\-\-\-p' "$OUT/maps_mid.txt")

printf '\n    %sSummary: %d regions encrypted by Apnea (+%d pre-existing kernel PROT_NONE filtered)%s\n' \
       "$BOLD" "$APNEA_ENCRYPTED" "$PREEXISTING_NONE" "$NC"
echo ""

printf '%s[3] Raw memory bytes at %s (sleeper .text) — gdb x/%dbx via ptrace:%s\n\n' \
    "$BOLD" "$DUMP_ADDR" "$DUMP_NBYTES" "$NC"

for label in pre mid post; do
    if [ -s "$OUT/bytes_${label}.txt" ]; then
        case "$label" in
            pre)  caption="PRE-SLEEP  (alive, machine code visible)" ;;
            mid)  caption="MID-SLEEP  (encrypted, ciphertext via ptrace bypass)" ;;
            post) caption="POST-SLEEP (woke up, bytes restored)" ;;
        esac
        printf '    %s%s%s\n' "$BOLD" "$caption" "$NC"
        sed 's/^/      /' "$OUT/bytes_${label}.txt"
        echo ""
    else
        printf '    (no data for %s)\n\n' "$label"
    fi
done

if cmp -s "$OUT/bytes_pre.txt" "$OUT/bytes_post.txt" 2>/dev/null; then
    printf '    %s[VERIFIED]%s PRE == POST  — bytes restored verbatim after wake\n' "$GREEN" "$NC"
else
    printf '    %s[WARN]%s     PRE != POST — decryption did not restore identical bytes\n' "$YELLOW" "$NC"
fi
if [ -s "$OUT/bytes_pre.txt" ] && [ -s "$OUT/bytes_mid.txt" ] \
   && ! cmp -s "$OUT/bytes_pre.txt" "$OUT/bytes_mid.txt" 2>/dev/null; then
    printf '    %s[VERIFIED]%s PRE != MID  — bytes changed during sleep (ciphertext)\n' "$GREEN" "$NC"
else
    printf '    %s[WARN]%s     PRE == MID — encryption did NOT alter bytes (bug?)\n' "$RED" "$NC"
fi
echo ""

banner "POC COMPLETE — SCREENSHOT THE THREE RESULT SECTIONS ABOVE"

echo "Raw artefacts: $OUT/maps_{pre,mid,post}.txt + $OUT/bytes_{pre,mid,post}.txt + $OUT/sleeper.log"
echo "Transfer:      scp -r ubuntu@<vm-ip>:$OUT ./apnea_poc_\$(date +%Y%m%d)"
echo ""