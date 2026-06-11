CFLAGS_STATIC := -no-pie -static
CFLAGS_PIE    := -fpie -pie

CFLAGS_NO_SANITIZE := $(filter-out -fsanitize=%,$(CFLAGS))

SLEEPER_SRCS := sleeper.c \
                ../../sleep/sleep_engine.c \
                ../../sleep/sleep_self.c \
                ../../sleep/region_tracker.c \
                ../../sleep/timer_wake.c \
                ../../sleep/context_save.S \
                ../../sleep/decrypt_stub_self.c \
                ../../sleep/stack_swap.S \
                ../../crypto/chacha20.c \
                ../../crypto/chacha20_stub.c \
                ../../crypto/key_derive.c \
                ../../common/errors.c

SLEEPER_LDFLAGS := -Wl,-T,../../sleep/implant.lds

.PHONY: all clean

all: hello_static hello_pie sleeper realistic_payload

hello_static: hello_static.c
	$(CC) $(CFLAGS_NO_SANITIZE) $(CFLAGS_STATIC) -o $@ $<

hello_pie: hello_pie.c
	$(CC) $(CFLAGS) $(CFLAGS_PIE) -o $@ $<

sleeper: $(SLEEPER_SRCS) ../../sleep/implant.lds
	$(CC) $(CFLAGS_NO_SANITIZE) $(CFLAGS_STATIC) $(SLEEPER_LDFLAGS) \
		-o $@ $(SLEEPER_SRCS) -lrt

REALISTIC_SRCS := realistic_payload.c \
                  ../../sleep/sleep_engine.c \
                  ../../sleep/sleep_self.c \
                  ../../sleep/region_tracker.c \
                  ../../sleep/timer_wake.c \
                  ../../sleep/context_save.S \
                  ../../sleep/decrypt_stub_self.c \
                  ../../sleep/stack_swap.S \
                  ../../crypto/chacha20.c \
                  ../../crypto/chacha20_stub.c \
                  ../../crypto/key_derive.c \
                  ../../common/errors.c

realistic_payload: $(REALISTIC_SRCS) ../../sleep/implant.lds
	$(CC) $(CFLAGS_NO_SANITIZE) $(CFLAGS_STATIC) $(SLEEPER_LDFLAGS) \
		-o $@ $(REALISTIC_SRCS) -lrt

clean:
	rm -f hello_static hello_pie sleeper realistic_payload
