/* args-echo.c — decode and echo packed arguments.
 *
 * Detonate with typed args, e.g.:  armory exec args-echo -- z:hello i:42
 * BeaconDataExtract pulls the string, BeaconDataInt the integer, in pack order.
 */
#include "beacon.h"

void go(char *args, int len) {
    datap parser;
    BeaconDataParse(&parser, args, len);

    char *s = BeaconDataExtract(&parser, 0);
    int   n = BeaconDataInt(&parser);

    BeaconPrintf(CALLBACK_OUTPUT, "string arg: %s | int arg: %d | total %d bytes",
                 s ? s : "(none)", n, len);
}
