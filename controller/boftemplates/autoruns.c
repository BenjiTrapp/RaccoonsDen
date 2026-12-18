/* autoruns.c — enumerate HKCU\Software\Microsoft\Windows\CurrentVersion\Run
 * (per-user autostart persistence). Read-only recon: what already runs at logon,
 * and where you might blend in. */
#include "beacon.h"

WINBOF_IMPORT long ADVAPI32$RegEnumValueA(PVOID key, DWORD index, char *name, DWORD *nameLen,
                                          DWORD *reserved, DWORD *type, u8 *data, DWORD *dataLen);

void go(char *args, int len) {
    (void)args;
    (void)len;
    PVOID key = 0;
    const char *sub = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    if (ADVAPI32$RegOpenKeyExA(HKEY_CURRENT_USER, sub, 0, KEY_READ, &key) != 0) {
        BeaconPrintf(CALLBACK_ERROR, "RegOpenKeyExA HKCU\\%s failed", sub);
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "HKCU\\%s", sub);

    DWORD i = 0;
    for (;;) {
        char name[256];
        u8   data[1024];
        DWORD nlen = sizeof(name), dlen = sizeof(data), type = 0;
        long r = ADVAPI32$RegEnumValueA(key, i, name, &nlen, 0, &type, data, &dlen);
        if (r != 0) break; /* ERROR_NO_MORE_ITEMS (259) or other → stop */
        if (type == 1) /* REG_SZ */
            BeaconPrintf(CALLBACK_OUTPUT, "  %s = %s", name, (char *)data);
        else
            BeaconPrintf(CALLBACK_OUTPUT, "  %s (type %lu, %lu bytes)",
                         name, (unsigned long)type, (unsigned long)dlen);
        i++;
    }
    if (i == 0) BeaconPrintf(CALLBACK_OUTPUT, "  (no Run entries)");
    ADVAPI32$RegCloseKey(key);
}
