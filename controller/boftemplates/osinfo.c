/* osinfo.c — OS version via NTDLL$RtlGetVersion (not subject to the GetVersionEx
 * manifest cap that pins Win8.1+ to 6.2). Situational awareness / target triage. */
#include "beacon.h"

typedef struct {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformId;
    WCHAR szCSDVersion[128];
} RTL_OSVERSIONINFOW;

WINBOF_IMPORT NTSTATUS NTDLL$RtlGetVersion(RTL_OSVERSIONINFOW *vi);

void go(char *args, int len) {
    (void)args;
    (void)len;
    RTL_OSVERSIONINFOW vi;
    vi.dwOSVersionInfoSize = sizeof(vi);
    if (NTDLL$RtlGetVersion(&vi) != 0) {
        BeaconPrintf(CALLBACK_ERROR, "RtlGetVersion failed");
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "Windows %lu.%lu build %lu",
                 (unsigned long)vi.dwMajorVersion,
                 (unsigned long)vi.dwMinorVersion,
                 (unsigned long)vi.dwBuildNumber);
}
