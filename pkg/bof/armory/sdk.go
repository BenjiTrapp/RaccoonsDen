package armory

import (
	"os"
	"path/filepath"
)

// writeSDK drops the beacon-compatibility SDK into dir so operators can compile
// custom BOFs against the same Beacon API the rascal loader implements
// (blueprint Module P.9.5). Files are only written if absent, so operator edits
// survive re-init.
func writeSDK(dir string) error {
	files := map[string]string{
		"beacon_compatibility.h":            beaconHeader,
		"beacon_compatibility.c":            beaconImpl,
		"Makefile.bof":                      makefileBOF,
		"README.md":                         sdkReadme,
		filepath.Join("example", "hello.c"): exampleHello,
	}
	for rel, content := range files {
		path := filepath.Join(dir, rel)
		if _, err := os.Stat(path); err == nil {
			continue // don't clobber operator edits
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// beaconHeader declares the Beacon API. Compile BOFs against this; the rascal
// loader supplies the real implementation at runtime. beacon_compatibility.c
// provides a local implementation for standalone testing only.
const beaconHeader = `#ifndef BEACON_COMPATIBILITY_H
#define BEACON_COMPATIBILITY_H

#include <stdint.h>
#include <windows.h>

/* Beacon Object File (BOF) API — the CobaltStrike-defined interface adopted by
 * Sliver, TrustedSec and the wider BOF ecosystem. Raccoon's Den's loader
 * implements these; link against this header when writing custom BOFs. */

typedef struct {
    char *original;
    char *buffer;
    int   length;
    int   size;
} datap;

typedef struct {
    char *original;
    char *buffer;
    int   length;
    int   size;
} formatp;

/* Argument parsing (packed by the operator with the same length-prefixed
 * format the loader emits). */
DECLSPEC_IMPORT void  BeaconDataParse(datap *parser, char *buffer, int size);
DECLSPEC_IMPORT int   BeaconDataInt(datap *parser);
DECLSPEC_IMPORT short BeaconDataShort(datap *parser);
DECLSPEC_IMPORT int   BeaconDataLength(datap *parser);
DECLSPEC_IMPORT char *BeaconDataExtract(datap *parser, int *size);

/* Output formatting. */
DECLSPEC_IMPORT void  BeaconFormatAlloc(formatp *format, int maxsz);
DECLSPEC_IMPORT void  BeaconFormatReset(formatp *format);
DECLSPEC_IMPORT void  BeaconFormatFree(formatp *format);
DECLSPEC_IMPORT void  BeaconFormatAppend(formatp *format, char *text, int len);
DECLSPEC_IMPORT void  BeaconFormatPrintf(formatp *format, char *fmt, ...);
DECLSPEC_IMPORT char *BeaconFormatToString(formatp *format, int *size);
DECLSPEC_IMPORT void  BeaconFormatInt(formatp *format, int value);

/* Output callbacks. */
#define CALLBACK_OUTPUT      0x0
#define CALLBACK_OUTPUT_OEM  0x1e
#define CALLBACK_ERROR       0x0d
#define CALLBACK_OUTPUT_UTF8 0x20

DECLSPEC_IMPORT void BeaconPrintf(int type, char *fmt, ...);
DECLSPEC_IMPORT void BeaconOutput(int type, char *data, int len);

/* Token / privilege helpers (best-effort on non-Windows loaders). */
DECLSPEC_IMPORT BOOL BeaconUseToken(HANDLE token);
DECLSPEC_IMPORT void BeaconRevertToken(void);
DECLSPEC_IMPORT BOOL BeaconIsAdmin(void);

#endif /* BEACON_COMPATIBILITY_H */
`

// beaconImpl is a minimal local implementation for compiling and testing BOFs
// standalone (outside the rascal). It prints output to stdout. The rascal loader
// replaces these symbols at runtime.
const beaconImpl = `#include "beacon_compatibility.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Local, standalone implementation for testing. Not used inside the rascal —
 * the loader provides its own. Reads big-endian length prefixes to match the
 * loader's packing. */

static int swap_endianess(int v) {
    return ((v & 0xFF) << 24) | ((v & 0xFF00) << 8) |
           ((v >> 8) & 0xFF00) | ((v >> 24) & 0xFF);
}

void BeaconDataParse(datap *parser, char *buffer, int size) {
    if (!parser) return;
    parser->original = buffer;
    parser->buffer   = buffer;
    parser->length   = size - 4;
    parser->size     = size - 4;
    if (buffer) parser->buffer += 4;
}

int BeaconDataInt(datap *parser) {
    int v = 0;
    if (!parser || parser->length < 4) return 0;
    memcpy(&v, parser->buffer, 4);
    parser->buffer += 4;
    parser->length -= 4;
    return v;
}

short BeaconDataShort(datap *parser) {
    short v = 0;
    if (!parser || parser->length < 2) return 0;
    memcpy(&v, parser->buffer, 2);
    parser->buffer += 2;
    parser->length -= 2;
    return v;
}

int BeaconDataLength(datap *parser) {
    return parser ? parser->length : 0;
}

char *BeaconDataExtract(datap *parser, int *size) {
    int len = 0;
    char *out = NULL;
    if (!parser || parser->length < 4) return NULL;
    memcpy(&len, parser->buffer, 4);
    len = swap_endianess(len);
    parser->buffer += 4;
    out = parser->buffer;
    parser->length -= 4;
    parser->length -= len;
    parser->buffer += len;
    if (size) *size = len;
    return out;
}

void BeaconFormatAlloc(formatp *format, int maxsz) {
    if (!format) return;
    format->original = (char *)calloc(maxsz, 1);
    format->buffer   = format->original;
    format->length   = 0;
    format->size     = maxsz;
}

void BeaconFormatReset(formatp *format) {
    if (!format) return;
    format->buffer = format->original;
    format->length = 0;
}

void BeaconFormatFree(formatp *format) {
    if (!format) return;
    free(format->original);
    format->original = format->buffer = NULL;
    format->length = format->size = 0;
}

void BeaconFormatAppend(formatp *format, char *text, int len) {
    if (!format || format->length + len > format->size) return;
    memcpy(format->buffer, text, len);
    format->buffer += len;
    format->length += len;
}

void BeaconFormatPrintf(formatp *format, char *fmt, ...) {
    va_list args;
    int n;
    if (!format) return;
    va_start(args, fmt);
    n = vsnprintf(format->buffer, format->size - format->length, fmt, args);
    va_end(args);
    if (n > 0) { format->buffer += n; format->length += n; }
}

char *BeaconFormatToString(formatp *format, int *size) {
    if (!format) return NULL;
    if (size) *size = format->length;
    return format->original;
}

void BeaconFormatInt(formatp *format, int value) {
    int v = swap_endianess(value);
    BeaconFormatAppend(format, (char *)&v, 4);
}

void BeaconPrintf(int type, char *fmt, ...) {
    va_list args;
    (void)type;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
}

void BeaconOutput(int type, char *data, int len) {
    (void)type;
    fwrite(data, 1, len, stdout);
}

BOOL BeaconUseToken(HANDLE token) { (void)token; return TRUE; }
void BeaconRevertToken(void) {}
BOOL BeaconIsAdmin(void) { return FALSE; }
`

const makefileBOF = `# Template Makefile for building custom BOFs against the Beacon API.
# Usage:  make -f Makefile.bof NAME=my-bof
#
# Produces:
#   $(NAME).elf.o    Linux x64 (ELF, loaded by pkg/bof/elf.go)
#   $(NAME).arm64.o  Linux ARM64 (for TrashPandaPaws)
#   $(NAME).x64.o    Windows x64 (COFF, loaded by pkg/bof/loader_windows.go)

NAME    ?= hello
SRC     ?= $(NAME).c
CFLAGS  := -Os -fno-stack-protector -fPIC -I.

CC_LINUX_X64   ?= gcc
CC_LINUX_ARM64 ?= aarch64-linux-gnu-gcc
CC_WIN_X64     ?= x86_64-w64-mingw32-gcc

all: linux-x64

linux-x64:
	$(CC_LINUX_X64) $(CFLAGS) -c -o $(NAME).elf.o $(SRC)

linux-arm64:
	$(CC_LINUX_ARM64) $(CFLAGS) -c -o $(NAME).arm64.o $(SRC)

windows-x64:
	$(CC_WIN_X64) $(CFLAGS) -c -o $(NAME).x64.o $(SRC)

clean:
	rm -f $(NAME).elf.o $(NAME).arm64.o $(NAME).x64.o

.PHONY: all linux-x64 linux-arm64 windows-x64 clean
`

const sdkReadme = `# Raccoon's Den BOF SDK

Compile custom Beacon Object Files against the Beacon API the rascal loader
implements.

## Quick start

    cp example/hello.c my-bof.c
    make -f Makefile.bof NAME=my-bof              # -> my-bof.elf.o (Linux x64)
    make -f Makefile.bof NAME=my-bof linux-arm64  # -> my-bof.arm64.o
    make -f Makefile.bof NAME=my-bof windows-x64  # -> my-bof.x64.o

## Add to the private armory

    kitgen armory add my-bof --file my-bof.elf.o --os linux --arch x64 \
        --entry go --desc "my custom recon BOF" --sign <ed25519-priv-b64>

## Deploy

    # From the controller REPL, against the selected peer:
    armory exec my-bof

## Notes

- The entry point is "go(char *args, int len)" by default.
- beacon_compatibility.c is a *local* implementation for standalone testing
  ("gcc my-bof.c beacon_compatibility.c -o test"). Inside the rascal the
  loader supplies its own Beacon API — do not link beacon_compatibility.c into
  the .o you ship.
`

const exampleHello = `#include "beacon_compatibility.h"

/* Minimal BOF. Entry point "go" receives the packed argument buffer. */
void go(char *args, int len) {
    datap parser;
    char *who;
    BeaconDataParse(&parser, args, len);
    who = BeaconDataExtract(&parser, NULL);
    BeaconPrintf(CALLBACK_OUTPUT, "hello from BOF, arg=%s\n", who ? who : "(none)");
}
`
