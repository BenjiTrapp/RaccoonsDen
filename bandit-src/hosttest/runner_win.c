/*
 * runner_win.c — execute a Bandit blob AS SHELLCODE on a real Windows host.
 *
 * BUILD-HOST / LAB ONLY. This is the E2E harness that answers the one question
 * pkg/bandit's unit tests cannot: does the blob run. It is deliberately the
 * HONEST execution shape rather than the easy one:
 *
 *   VirtualAlloc(PAGE_READWRITE) -> copy -> VirtualProtect(PAGE_EXECUTE_READ)
 *   -> call offset 0
 *
 * RW-then-RX, never RWX. That is the mapping bandit.h's "no mutable globals"
 * rule exists for, so running it any other way would not test the claim.
 *
 * It takes the blob as a file rather than embedding it, so the same runner
 * tests an unpatched blob (which must return 1 from the abi check — a network-
 * free smoke test of entry-at-offset-0 and the RIP-relative config read) and a
 * patched one (which beacons).
 *
 *   zig cc -target x86_64-windows-gnu -O2 -o runner.exe runner_win.c
 *   runner.exe bandit.bin
 */
#include <windows.h>
#include <stdio.h>

typedef int (*blob_fn)(void);

int main(int argc, char **argv) {
    HANDLE f;
    DWORD size = 0, got = 0, old = 0;
    unsigned char *buf;
    void *mem;
    blob_fn fn;
    int rc;

    if (argc < 2) {
        printf("usage: %s <bandit.bin>\n", argv[0]);
        return 2;
    }

    f = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        printf("RUNNER: open %s failed, GLE=%lu\n", argv[1], (unsigned long)GetLastError());
        return 1;
    }
    size = GetFileSize(f, NULL);
    buf = (unsigned char *)HeapAlloc(GetProcessHeap(), 0, size);
    if (!buf || !ReadFile(f, buf, size, &got, NULL) || got != size) {
        printf("RUNNER: read failed, GLE=%lu\n", (unsigned long)GetLastError());
        CloseHandle(f);
        return 1;
    }
    CloseHandle(f);
    printf("RUNNER: blob %lu bytes\n", (unsigned long)size);

    mem = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) {
        printf("RUNNER: VirtualAlloc failed, GLE=%lu\n", (unsigned long)GetLastError());
        return 1;
    }
    memcpy(mem, buf, size);

    /* RW -> RX. If the blob had a mutable global it would fault after this. */
    if (!VirtualProtect(mem, size, PAGE_EXECUTE_READ, &old)) {
        printf("RUNNER: VirtualProtect RX failed, GLE=%lu\n", (unsigned long)GetLastError());
        return 1;
    }
    printf("RUNNER: mapped RX at %p, calling offset 0\n", mem);
    fflush(stdout);

    fn = (blob_fn)mem;
    rc = fn();

    printf("RUNNER: blob returned %d\n", rc);
    return 0;
}
