/* hostname.c — print the computer name via KERNEL32$GetComputerNameA. */
#include "beacon.h"

WINBOF_IMPORT BOOL KERNEL32$GetComputerNameA(char *buf, DWORD *len);

void go(char *args, int len) {
    (void)args;
    (void)len;
    char  host[257];
    DWORD n = sizeof(host);
    if (KERNEL32$GetComputerNameA(host, &n)) {
        BeaconPrintf(CALLBACK_OUTPUT, "hostname: %s", host);
    } else {
        BeaconPrintf(CALLBACK_ERROR, "GetComputerNameA failed");
    }
}
