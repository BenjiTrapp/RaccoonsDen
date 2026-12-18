/* whoami.c — print the current user via ADVAPI32$GetUserNameA.
 *
 * Shows how to declare an extra dynamic import inline (beyond the ones already
 * in beacon.h) and call it through the MODULE$Func resolution the loader wires up.
 */
#include "beacon.h"

WINBOF_IMPORT BOOL ADVAPI32$GetUserNameA(char *buf, DWORD *len);

void go(char *args, int len) {
    (void)args;
    (void)len;
    char  name[257];
    DWORD n = sizeof(name);
    if (ADVAPI32$GetUserNameA(name, &n)) {
        BeaconPrintf(CALLBACK_OUTPUT, "current user: %s", name);
    } else {
        BeaconPrintf(CALLBACK_ERROR, "GetUserNameA failed");
    }
}
