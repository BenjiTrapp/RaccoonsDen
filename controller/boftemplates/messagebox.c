/* messagebox.c — pop a MessageBox (USER32$MessageBoxA). The classic "did my BOF
 * actually execute?" proof, handy for a first Test-on-peer run.
 * NOTE: renders on the active interactive desktop / the beacon process's session —
 * on a headless or session-0 host it will not be visible and returns immediately.
 * Detonate with a message, e.g.:  armory exec messagebox -- z:hello */
#include "beacon.h"

WINBOF_IMPORT int USER32$MessageBoxA(HANDLE wnd, const char *text, const char *cap, u32 type);

void go(char *args, int len) {
    datap parser;
    BeaconDataParse(&parser, args, len);
    char *msg = BeaconDataExtract(&parser, 0);
    if (!msg || !*msg) msg = "BOF executed";
    USER32$MessageBoxA(0, msg, "BOF", 0);
    BeaconPrintf(CALLBACK_OUTPUT, "MessageBoxA returned (msg: %s)", msg);
}
