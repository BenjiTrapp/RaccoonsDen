/* execbof.c — Linux (ELF) direct-exec Beacon Object File.
 *
 * The "quieter run" path (see the controller's `run --bof`): instead of
 * /bin/sh -c "<cmd>" (the shell fallback / plain `run`), this BOF runs the
 * target binary DIRECTLY via fork()+execvp(). Effect on the process tree:
 *
 *     plain run:   rascal ── /bin/sh ── <target>      (2 children, sh -c artifact)
 *     run --bof:   rascal ── <target>                 (1 child, no shell, no -c line)
 *
 * HONEST LIMIT (documented, intentional — not evasion): this STILL spawns a
 * child process. The kernel/EDR process-creation telemetry is unchanged —
 * auditd `execve`, Sysmon-for-Linux EID 1, and the parent-PID edge from the
 * rascal to the target are all still emitted. What is removed is only the
 * intermediate /bin/sh process and its `sh -c "<cmdline>"` command-line
 * artifact. In some estates an implant DIRECTLY parenting a binary is *more*
 * anomalous than one going through a shell — treat this as a tree-shaping
 * choice, not a detection bypass. (Paired detection: detection/sigma/
 * direct_exec_bof.yml.)
 *
 * Args (packed by pkg/bof/execbof.PackArgv via bof.PackArgs):
 *   [0] argc as a decimal string   (Extract + b_atoi — avoids the loader's
 *                                    length-prefixed-vs-bare Int() ambiguity,
 *                                    same convention as the vncserver BOF)
 *   [1..argc] argv strings         (each NUL-terminated by PackArgs)
 *
 * Single translation unit; all externs resolve against the rascal's own libc
 * via the loader's dlsym(RTLD_DEFAULT). Built for x86_64 and aarch64 by
 * build.sh. Windows (COFF) is a documented rest-gap (see execbof.go).
 */

/* ---- Beacon API (subset) ------------------------------------------------- */
typedef struct { char *original; char *buffer; int length; int size; } datap;
#define CALLBACK_OUTPUT 0x0
#define CALLBACK_ERROR  0x0d
extern void  BeaconDataParse(datap *parser, char *buffer, int size);
extern char *BeaconDataExtract(datap *parser, int *size);
extern void  BeaconPrintf(int type, const char *fmt, ...);
extern void  BeaconOutput(int type, const char *data, int len);

/* ---- libc externs (resolved by the ELF loader via dlsym(RTLD_DEFAULT)) --- */
extern int  pipe(int fds[2]);
extern int  fork(void);
extern int  dup2(int oldfd, int newfd);
extern int  close(int fd);
extern long read(int fd, void *buf, unsigned long count);
extern int  execvp(const char *file, char *const argv[]);
extern int  waitpid(int pid, int *status, int options);
extern void _exit(int code);

/* ---- freestanding helpers (no CRT) --------------------------------------- */
static int b_atoi(const char *s) {
    int v = 0;
    if (!s) return 0;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return v;
}

#define MAX_ARGV 64

void go(char *args, int alen) {
    datap parser;
    BeaconDataParse(&parser, args, alen);

    int sz = 0;
    char *argcStr = BeaconDataExtract(&parser, &sz);
    int argc = b_atoi(argcStr);
    if (argc <= 0) {
        BeaconPrintf(CALLBACK_ERROR, "runbof: empty argv");
        return;
    }
    if (argc > MAX_ARGV) argc = MAX_ARGV;

    /* The loader returns each Extract in freshly malloc'd memory that lives for
     * the whole BOF run, so keeping the pointers in argv[] is safe. */
    char *argv[MAX_ARGV + 1];
    for (int i = 0; i < argc; i++) {
        sz = 0;
        argv[i] = BeaconDataExtract(&parser, &sz);
        if (!argv[i]) { argc = i; break; }
    }
    argv[argc] = 0;
    if (argc == 0 || !argv[0] || argv[0][0] == 0) {
        BeaconPrintf(CALLBACK_ERROR, "runbof: no program to exec");
        return;
    }

    int fds[2];
    if (pipe(fds) != 0) {
        BeaconPrintf(CALLBACK_ERROR, "runbof: pipe() failed");
        return;
    }

    int pid = fork();
    if (pid < 0) {
        BeaconPrintf(CALLBACK_ERROR, "runbof: fork() failed");
        close(fds[0]);
        close(fds[1]);
        return;
    }

    if (pid == 0) {
        /* Child: only async-signal-safe calls before execvp (classic safe
         * fork+exec — no Go runtime work happens here). Redirect stdout+stderr
         * into the pipe, then exec the target DIRECTLY (no /bin/sh). */
        dup2(fds[1], 1);
        dup2(fds[1], 2);
        close(fds[0]);
        close(fds[1]);
        execvp(argv[0], argv);
        _exit(127); /* exec failed (ENOENT/EACCES) */
    }

    /* Parent: drain the child's output, then reap. */
    close(fds[1]);
    char buf[4096];
    long n;
    while ((n = read(fds[0], buf, sizeof(buf))) > 0) {
        BeaconOutput(CALLBACK_OUTPUT, buf, (int)n);
    }
    close(fds[0]);

    int status = 0;
    waitpid(pid, &status, 0);
    int code = (status >> 8) & 0xff; /* WEXITSTATUS */
    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[runbof] %s exited %d (direct execve, no shell parent)",
                 argv[0], code);
}
