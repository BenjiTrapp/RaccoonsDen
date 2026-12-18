/* isadmin.c — quick elevation check via the Beacon API's BeaconIsAdmin.
 * Privesc triage: is this beacon already running elevated? No Win32 imports needed —
 * the loader provides BeaconIsAdmin. */
#include "beacon.h"

BEACON_IMPORT BOOL BeaconIsAdmin(void);

void go(char *args, int len) {
    (void)args;
    (void)len;
    BeaconPrintf(CALLBACK_OUTPUT, "elevated (admin): %s", BeaconIsAdmin() ? "yes" : "no");
}
