COMMON_SRCS := ../common/errors.c

LOADER_SRCS := ../loader/elf_parser.c \
               ../loader/mapper.c \
               ../loader/relocator.c

PHASE5_SRCS := ../loader/stack_builder.c \
               ../loader/entry_x64.s

PHASE6_SRCS := ../loader/loader.c

CRYPTO_SRCS := ../crypto/chacha20.c \
               ../crypto/key_derive.c

REGION_TRACKER_SRCS := ../sleep/region_tracker.c

TIMER_WAKE_SRCS := ../sleep/timer_wake.c

SLEEP_ENGINE_SRCS := ../sleep/region_tracker.c \
                     ../sleep/sleep_engine.c \
                     ../sleep/timer_wake.c \
                     ../sleep/context_save.S

DECRYPT_STUB_SRCS := ../sleep/region_tracker.c \
                     ../sleep/sleep_engine.c \
                     ../sleep/timer_wake.c \
                     ../sleep/decrypt_stub.S

RT_LIBS := -lrt

.PHONY: all clean

all: test_elf_parser test_mapper test_relocator test_loader_e2e test_loader test_chacha20 test_region_tracker test_sleep_engine test_decrypt_stub test_timer_wake

test_elf_parser: test_elf_parser.c $(LOADER_SRCS) $(COMMON_SRCS)
	$(CC) $(CFLAGS) -o $@ $^

test_mapper: test_mapper.c $(LOADER_SRCS) $(COMMON_SRCS)
	$(CC) $(CFLAGS) -o $@ $^

test_relocator: test_relocator.c $(LOADER_SRCS) $(COMMON_SRCS)
	$(CC) $(CFLAGS) -o $@ $^

test_loader_e2e: test_loader_e2e.c $(LOADER_SRCS) $(PHASE5_SRCS) $(COMMON_SRCS)
	$(CC) $(CFLAGS) -o $@ $^

test_loader: test_loader.c $(LOADER_SRCS) $(PHASE5_SRCS) $(PHASE6_SRCS) $(COMMON_SRCS)
	$(CC) $(CFLAGS) -o $@ $^

test_chacha20: test_chacha20.c $(CRYPTO_SRCS) $(COMMON_SRCS)
	$(CC) $(CFLAGS) -o $@ $^

test_region_tracker: test_region_tracker.c $(REGION_TRACKER_SRCS) $(COMMON_SRCS)
	$(CC) $(CFLAGS) -o $@ $^

test_sleep_engine: test_sleep_engine.c $(SLEEP_ENGINE_SRCS) $(CRYPTO_SRCS) $(COMMON_SRCS)
	$(CC) $(CFLAGS) -o $@ $^ $(RT_LIBS)

test_decrypt_stub: test_decrypt_stub.c $(DECRYPT_STUB_SRCS) $(CRYPTO_SRCS) $(COMMON_SRCS)
	$(CC) $(CFLAGS) -o $@ $^ $(RT_LIBS)

test_timer_wake: test_timer_wake.c $(TIMER_WAKE_SRCS) $(COMMON_SRCS)
	$(CC) $(CFLAGS) -o $@ $^ $(RT_LIBS)

clean:
	rm -f test_elf_parser test_mapper test_relocator test_loader_e2e test_loader test_chacha20 test_region_tracker test_sleep_engine test_decrypt_stub test_timer_wake
