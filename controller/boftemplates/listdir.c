/* listdir.c — list a directory (KERNEL32$FindFirstFileA/FindNextFileA).
 * Detonate with a search glob, e.g.:  armory exec listdir -- z:C:\\Users\\*
 * With no argument it lists C:\\*  . Read-only situational awareness. */
#include "beacon.h"

typedef struct { DWORD low, high; } FILETIME_T;

typedef struct {
    DWORD      dwFileAttributes;
    FILETIME_T ftCreationTime;
    FILETIME_T ftLastAccessTime;
    FILETIME_T ftLastWriteTime;
    DWORD      nFileSizeHigh;
    DWORD      nFileSizeLow;
    DWORD      dwReserved0;
    DWORD      dwReserved1;
    char       cFileName[260];
    char       cAlternateFileName[14];
} WIN32_FIND_DATAA;

#define FILE_ATTRIBUTE_DIRECTORY 0x10
#define INVALID_HANDLE_VALUE ((HANDLE)-1)

WINBOF_IMPORT HANDLE KERNEL32$FindFirstFileA(const char *pat, WIN32_FIND_DATAA *fd);
WINBOF_IMPORT BOOL   KERNEL32$FindNextFileA(HANDLE h, WIN32_FIND_DATAA *fd);
WINBOF_IMPORT BOOL   KERNEL32$FindClose(HANDLE h);

void go(char *args, int len) {
    datap parser;
    BeaconDataParse(&parser, args, len);
    char *pat = BeaconDataExtract(&parser, 0);
    if (!pat || !*pat) pat = "C:\\*";

    WIN32_FIND_DATAA fd;
    HANDLE h = KERNEL32$FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        BeaconPrintf(CALLBACK_ERROR, "FindFirstFileA(%s) failed", pat);
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "listing %s", pat);
    do {
        int dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        BeaconPrintf(CALLBACK_OUTPUT, "  %s %10lu  %s",
                     dir ? "<DIR>" : "     ",
                     (unsigned long)fd.nFileSizeLow, fd.cFileName);
    } while (KERNEL32$FindNextFileA(h, &fd));
    KERNEL32$FindClose(h);
}
