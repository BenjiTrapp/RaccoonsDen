/* process-enum.c — list running processes via CreateToolhelp32Snapshot.
 *
 * Demonstrates a KERNEL32$ import loop and returning multi-line output with
 * BeaconPrintf. No arguments. `armory exec process-enum`.
 */
#include "beacon.h"

#ifdef _WIN32

void go(char *args, int len) {
    (void)args;
    (void)len;

    HANDLE snap = KERNEL32$CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (!snap || snap == (HANDLE)-1) {
        BeaconPrintf(CALLBACK_ERROR, "CreateToolhelp32Snapshot failed (err=%lu)", KERNEL32$GetLastError());
        return;
    }

    PROCESSENTRY32 pe;
    for (int i = 0; i < (int)sizeof(pe); i++) ((u8 *)&pe)[i] = 0;
    pe.dwSize = sizeof(pe);

    int count = 0;
    if (KERNEL32$Process32First(snap, &pe)) {
        do {
            BeaconPrintf(CALLBACK_OUTPUT, "%6lu  %6lu  %s",
                         (unsigned long)pe.th32ProcessID,
                         (unsigned long)pe.th32ParentProcessID,
                         pe.szExeFile);
            count++;
        } while (KERNEL32$Process32Next(snap, &pe));
    }
    KERNEL32$CloseHandle(snap);
    BeaconPrintf(CALLBACK_OUTPUT, "[*] %d processes", count);
}

#else
void go(char *args, int len) { (void)args; (void)len; }
#endif
