/* registry-read.c — read a single REG_SZ / REG_DWORD value from the registry.
 *
 * Args (packed by the controller's `-- <typed args>` packer): a hive selector int
 * (0=HKCU, 1=HKLM), then the subkey path, then the value name. Demonstrates
 * BeaconDataParse/Int/Extract + ADVAPI32$ imports.
 *
 *   armory exec registry-read -- 1 "SOFTWARE\Microsoft\Windows NT\CurrentVersion" "ProductName"
 */
#include "beacon.h"

#ifdef _WIN32

void go(char *args, int len) {
    if (!args || len <= 0) {
        BeaconPrintf(CALLBACK_ERROR, "usage: <hive:0=HKCU,1=HKLM> <subkey> <value>");
        return;
    }
    datap parser;
    BeaconDataParse(&parser, args, len);
    int hiveSel = BeaconDataInt(&parser);
    int subLen = 0, valLen = 0;
    char *sub = BeaconDataExtract(&parser, &subLen);
    char *val = BeaconDataExtract(&parser, &valLen);
    if (!sub) {
        BeaconPrintf(CALLBACK_ERROR, "missing subkey");
        return;
    }

    PVOID root = hiveSel == 1 ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
    PVOID key = 0;
    if (ADVAPI32$RegOpenKeyExA(root, sub, 0, KEY_READ, &key) != 0) {
        BeaconPrintf(CALLBACK_ERROR, "RegOpenKeyExA failed for %s", sub);
        return;
    }

    u8 data[1024];
    for (int i = 0; i < (int)sizeof(data); i++) data[i] = 0;
    DWORD dataLen = sizeof(data) - 1;
    DWORD type = 0;
    long rc = ADVAPI32$RegQueryValueExA(key, val ? val : "", 0, &type, data, &dataLen);
    ADVAPI32$RegCloseKey(key);

    if (rc != 0) {
        BeaconPrintf(CALLBACK_ERROR, "RegQueryValueExA failed (rc=%ld)", rc);
        return;
    }
    if (type == 4 /* REG_DWORD */) {
        BeaconPrintf(CALLBACK_OUTPUT, "%s = %lu (REG_DWORD)", val, (unsigned long)*(DWORD *)data);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "%s = %s", val, (char *)data);
    }
}

#else
void go(char *args, int len) { (void)args; (void)len; }
#endif
