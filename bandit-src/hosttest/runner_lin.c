/*
 * runner_lin.c — execute a Bandit blob AS SHELLCODE on a real Linux host.
 *
 * BUILD-HOST / LAB ONLY, and the Linux counterpart of runner_win.c. Same
 * deliberate shape: the honest one, not the easy one.
 *
 *   mmap(PROT_READ|PROT_WRITE) -> copy -> mprotect(PROT_READ|PROT_EXEC)
 *   -> call offset 0
 *
 * RW-then-RX, never RWX. A PROT_READ|PROT_WRITE|PROT_EXEC anonymous mapping is
 * one of the cheapest things a Linux EDR can alert on, and it is also the thing
 * bandit.h's "no mutable globals" rule exists to make unnecessary — so running
 * the blob any other way would not test the claim.
 *
 * It takes the blob as a file rather than embedding it, so the same runner
 * tests an unpatched blob (which must return 1 from the abi check — a
 * network-free smoke test of entry-at-offset-0 and the PC-relative config read)
 * and a patched one (which beacons).
 *
 *   cc -O2 -o runner runner_lin.c
 *   ./runner bandit.bin
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>

typedef int (*blob_fn)(void);

int main(int argc, char **argv) {
    int fd;
    struct stat st;
    unsigned char *buf;
    void *mem;
    blob_fn fn;
    int rc;
    size_t n;

    if (argc < 2) {
        printf("usage: %s <bandit.bin>\n", argv[0]);
        return 2;
    }

    fd = open(argv[1], O_RDONLY);
    if (fd < 0) {
        perror("RUNNER: open");
        return 1;
    }
    if (fstat(fd, &st) != 0) {
        perror("RUNNER: fstat");
        close(fd);
        return 1;
    }
    n = (size_t)st.st_size;
    buf = malloc(n);
    if (!buf || read(fd, buf, n) != (ssize_t)n) {
        perror("RUNNER: read");
        close(fd);
        return 1;
    }
    close(fd);
    printf("RUNNER: blob %zu bytes\n", n);

    mem = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        perror("RUNNER: mmap");
        return 1;
    }
    memcpy(mem, buf, n);

    /* RW -> RX. If the blob had a mutable global it would fault after this. */
    if (mprotect(mem, n, PROT_READ | PROT_EXEC) != 0) {
        perror("RUNNER: mprotect RX");
        return 1;
    }
    printf("RUNNER: mapped RX at %p, calling offset 0\n", mem);
    fflush(stdout);

    /* An instruction-cache flush is not needed for a freshly mapped page on
     * x86-64, but on arm64 the I-cache and D-cache are not coherent and writing
     * code through a data mapping is exactly the case that needs the barrier.
     * __builtin___clear_cache is the portable spelling. */
    __builtin___clear_cache((char *)mem, (char *)mem + n);

    fn = (blob_fn)mem;
    rc = fn();

    printf("RUNNER: blob returned %d\n", rc);
    return 0;
}
