/* skeleton.c — blank BOF starter.
 *
 * The loader calls go() with the packed BeaconData blob the operator supplies
 * via `armory exec <name> -- <typed args>` (or an empty buffer when none). Pull
 * typed arguments off the parser, do the work, and stream results back with
 * BeaconPrintf / BeaconOutput. Add more `WINBOF_IMPORT MODULE$Func(...)` decls
 * (see beacon.h) as your BOF needs them.
 */
#include "beacon.h"

void go(char *args, int len) {
    datap parser;
    BeaconDataParse(&parser, args, len);

    /* Example: pull a string argument (packed with `-- z:hello`).
     * char *who = BeaconDataExtract(&parser, 0);
     * int   n   = BeaconDataInt(&parser); */

    BeaconPrintf(CALLBACK_OUTPUT, "skeleton BOF running (args=%d bytes)", len);
}
