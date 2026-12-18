#
# preload capture library
#
# Linux is the primary target. macOS builds for local testing only; see the
# note at the bottom of tls_capture.c about dyld and SIP.
#

UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

SRC := tls_capture.c agent_io.c rules.c hold.c
HDR := protocol.h frame.h agent.h rules.h hold.h versions.map

# Objects go into a per-platform directory. Without this, building in a Linux
# container and then on the macOS host reuses stale ELF objects and the link
# fails with "unknown file type".
OBJDIR := build/$(UNAME_S)-$(UNAME_M)

CFLAGS  ?= -O2 -g -fPIC -Wall -Wextra -Wno-unused-parameter
LDFLAGS ?=
LDLIBS  :=

ifeq ($(UNAME_S),Linux)
  TARGET  := libshim.so
  CFLAGS  += -D_GNU_SOURCE -pthread
  LDFLAGS += -shared -Wl,--no-as-needed -Wl,--version-script=versions.map
  LDLIBS  += -ldl -pthread
endif

ifeq ($(UNAME_S),Darwin)
  TARGET  := libshim.dylib
  LDFLAGS += -dynamiclib
  LDLIBS  += -lpthread
  # The interpose table needs the real addresses of libssl's symbols, so unlike
  # the ELF build this one links against OpenSSL rather than resolving
  # everything through dlsym at runtime.
  OPENSSL_PREFIX := $(shell pkg-config --variable=prefix openssl 2>/dev/null)
  ifeq ($(OPENSSL_PREFIX),)
    OPENSSL_PREFIX := $(firstword $(wildcard /opt/homebrew/opt/openssl@3 /usr/local/opt/openssl@3))
  endif
  ifeq ($(OPENSSL_PREFIX),)
    $(error macOS builds need OpenSSL headers; install with "brew install openssl@3")
  endif
  CFLAGS  += -I$(OPENSSL_PREFIX)/include
  LDFLAGS += -L$(OPENSSL_PREFIX)/lib
  LDLIBS  += -lssl -lcrypto
endif

# Fallback for the BSDs and Solaris: same shape as Linux, different libs.
ifeq ($(TARGET),)
  TARGET  := libshim.so
  LDFLAGS += -shared
  LDLIBS  += -lpthread
endif

OBJ := $(addprefix $(OBJDIR)/,$(SRC:.c=.o))

.PHONY: all clean strip verify test

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(LDFLAGS) -o $@ $(OBJ) $(LDLIBS)

$(OBJDIR)/%.o: %.c $(HDR)
	@mkdir -p $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

# Undefined symbols are expected: SSL_* and gnutls_* resolve in the host
# process at load time, not here. What this checks is the reverse, that we do
# export the interposers the loader has to see.
verify: $(TARGET)
ifeq ($(UNAME_S),Linux)
	@echo "exported interposers:"
	@nm -D --defined-only $(TARGET) | grep -E " T (SSL|gnutls)" | sort
endif

strip: $(TARGET)
	strip -x $(TARGET)

# Unit tests for the agent's pure logic. The hooks themselves need a real TLS
# client and live in the end-to-end suite; this covers the parts that can be
# called directly.
TEST_BIN := $(OBJDIR)/test_agent

# The test links agent_io.c, rules.c and hold.c, none of which touches a TLS
# library, so it needs pthread and nothing else. Reusing the dylib's LDLIBS would
# drag in libssl for no reason.
TEST_LIBS := -lpthread
ifeq ($(UNAME_S),Linux)
  TEST_LIBS += -ldl
endif

test: $(TEST_BIN)
	@$(TEST_BIN)

$(TEST_BIN): tests/test_agent.c agent_io.c rules.c hold.c $(HDR)
	@mkdir -p $(OBJDIR)
	$(CC) $(CFLAGS) -o $@ tests/test_agent.c agent_io.c rules.c hold.c $(TEST_LIBS)

clean:
	rm -rf build
	rm -f $(TARGET) *.o
