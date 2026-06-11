CC ?= gcc
CFLAGS_BASE := -Wall -Wextra -Werror -Wpedantic -std=c11 -O2 -D_GNU_SOURCE

ASM_SRC   := x86_64/stager.asm
ASM_INC   := x86_64/syscall_defs.inc
STAGE2_SRC := x86_64/stage2_hello.asm

RAW_BIN   := stager.bin
ASM_OBJ   := stager.o
BLOB_H    := stager_blob.h
STAGE2_BIN := stage2_hello.bin

TEST_BIN  := test_harness

.PHONY: all blob stage2 test test-stage2 clean

all: $(TEST_BIN) $(STAGE2_BIN)

$(BLOB_H) $(RAW_BIN): $(ASM_SRC) $(ASM_INC) extract.sh
	bash extract.sh

blob: $(BLOB_H)

$(STAGE2_BIN): $(STAGE2_SRC) $(ASM_INC)
	nasm -f bin -i x86_64/ $(STAGE2_SRC) -o $(STAGE2_BIN)
	@echo "[stage2] size: $$(stat -c%s $(STAGE2_BIN)) bytes"
	@NULLS=$$(xxd -c1 -p $(STAGE2_BIN) | awk '/^00$$/{c++} END{print c+0}'); \
		echo "[stage2] null bytes: $$NULLS"; \
		[ "$$NULLS" -eq 0 ] || (echo "[stage2] ERROR: nulls present" >&2; exit 1)

stage2: $(STAGE2_BIN)

$(TEST_BIN): test_harness.c $(BLOB_H)
	$(CC) $(CFLAGS_BASE) -o $@ test_harness.c

test: $(TEST_BIN)
	@echo "=== test_harness with embedded exit42 ==="
	@./$(TEST_BIN) && echo "[stager] test PASS" || (echo "[stager] test FAIL"; exit 1)

test-stage2: $(TEST_BIN) $(STAGE2_BIN)
	@echo "=== test_harness with stage2_hello.bin ==="
	@./$(TEST_BIN) ./$(STAGE2_BIN) && echo "[stager] test-stage2 PASS" || (echo "[stager] test-stage2 FAIL"; exit 1)

clean:
	rm -f $(ASM_OBJ) $(RAW_BIN) $(BLOB_H) $(STAGE2_BIN) $(TEST_BIN)
