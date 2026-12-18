/* hello.c — the minimal BOF: entry point + a Beacon callback.
 *
 * A BOF's entry point is `go(char *args, int len)`. `args` is the packed argument
 * blob (empty here); use BeaconPrintf/BeaconOutput to return output to the operator.
 * Compile from the Designer (zig cc → COFF x64), Deploy to the Private Armory, then
 * `armory exec hello`.
 */
#include "beacon.h"

#ifdef _WIN32

void go(char *args, int len) {
    (void)args;
    (void)len;
    BeaconPrintf(CALLBACK_OUTPUT, "hello from a designer BOF (args=%d bytes)", len);
}

#else
void go(char *args, int len) { (void)args; (void)len; }
#endif
