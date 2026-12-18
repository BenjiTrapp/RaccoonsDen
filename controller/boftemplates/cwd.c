/* cwd.c — print the current working directory (KERNEL32$GetCurrentDirectoryA).
 * Situational awareness: where is the beacon process rooted. */
#include "beacon.h"

WINBOF_IMPORT DWORD KERNEL32$GetCurrentDirectoryA(DWORD len, char *buf);

void go(char *args, int len) {
    (void)args;
    (void)len;
    char cwd[520];
    DWORD n = KERNEL32$GetCurrentDirectoryA(sizeof(cwd), cwd);
    if (n == 0 || n >= sizeof(cwd)) {
        BeaconPrintf(CALLBACK_ERROR, "GetCurrentDirectoryA failed");
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "cwd: %s", cwd);
}
