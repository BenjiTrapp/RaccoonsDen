/* bofdefs.h — Beacon Object File declarations for the Kerberos-relay capture
 * BOF (KrbRelay-style, T1557 / T1558). Windows-only COFF. Shares the loader
 * conventions used across bof-src/ (Win32 imports resolved by the COFF loader
 * as LIB$Func externals; Beacon API imported by name).
 *
 * ROLE: this BOF is the WINDOWS-ONLY HALF of the relay. It (1) triggers a local
 * authenticated RPC/COM connection from a privileged principal (the machine
 * account) to a loopback endpoint of the operator's choosing, (2) captures the
 * Kerberos AP-REQ that principal presents, and (3) streams the raw token to the
 * operator's Go relay bridge (pkg/relay KerberosBridge) over a TCP port the
 * operator forwards across the mesh. All relay logic + the privileged action
 * (RBCD / Shadow-Credentials / ESC8) live in Go — the BOF carries none of it.
 *
 * AUTHORIZED RED-TEAM TOOLING. Detection + rest-gaps in README.md. This object
 * is COMPILE- + SYMBOL-HYGIENE-verified only; it is not detonated in CI (no
 * Windows target on the build host).
 */
#ifndef RD_KRBRELAY_BOFDEFS_H
#define RD_KRBRELAY_BOFDEFS_H

#ifdef _WIN32
#  define BEACON_IMPORT __declspec(dllimport)
#  define WINBOF_IMPORT __declspec(dllimport)
#else
#  define BEACON_IMPORT
#  define WINBOF_IMPORT
#endif

typedef unsigned long long u64;
typedef unsigned int       u32;
typedef unsigned short     u16;
typedef unsigned char      u8;

/* ---- Beacon API (subset) ------------------------------------------------- */
typedef struct {
    char *original;
    char *buffer;
    int   length;
    int   size;
} datap;

#define CALLBACK_OUTPUT 0x0
#define CALLBACK_ERROR  0x0d

BEACON_IMPORT void   BeaconDataParse(datap *parser, char *buffer, int size);
BEACON_IMPORT char  *BeaconDataExtract(datap *parser, int *size);
BEACON_IMPORT int    BeaconDataInt(datap *parser);
BEACON_IMPORT short  BeaconDataShort(datap *parser);
BEACON_IMPORT void   BeaconPrintf(int type, const char *fmt, ...);

/* ---- Win32 base types ---------------------------------------------------- */
typedef void          *HANDLE;
typedef void          *PVOID;
typedef void          *LPVOID;
typedef int            BOOL;
typedef int            NTSTATUS;
typedef unsigned long  DWORD;
typedef unsigned long  ULONG;
typedef unsigned short USHORT;
typedef unsigned char  BYTE;
typedef char          *LPSTR;
typedef const char    *LPCSTR;
typedef unsigned short WCHAR;
typedef WCHAR         *LPWSTR;
typedef const WCHAR   *LPCWSTR;
typedef unsigned long long ULONG_PTR;
typedef unsigned int   UINT;
typedef long           LONG;

#define WINAPI __stdcall
#define TRUE   1
#define FALSE  0
#define INVALID_SOCKET_VALUE (~(unsigned long long)0)

/* ---- Winsock (WS2_32) ---------------------------------------------------- */
typedef unsigned long long SOCKET;
typedef unsigned short     WORD;

typedef struct {
    WORD  wVersion;
    WORD  wHighVersion;
    char  szDescription[257];
    char  szSystemStatus[129];
    unsigned short iMaxSockets;
    unsigned short iMaxUdpDg;
    char *lpVendorInfo;
} WSADATA;

typedef struct in_addr { ULONG s_addr; } IN_ADDR;
typedef struct sockaddr     { USHORT sa_family; char sa_data[14]; } SOCKADDR;
typedef struct sockaddr_in {
    USHORT  sin_family;
    USHORT  sin_port;   /* network byte order */
    IN_ADDR sin_addr;
    char    sin_zero[8];
} SOCKADDR_IN;

#define AF_INET      2
#define SOCK_STREAM  1
#define IPPROTO_TCP  6
#define SOL_SOCKET   0xffff
#define SO_REUSEADDR 0x0004
#define SOMAXCONN    0x7fffffff

WINBOF_IMPORT int    WINAPI WS2_32$WSAStartup(WORD, WSADATA *);
WINBOF_IMPORT int    WINAPI WS2_32$WSACleanup(void);
WINBOF_IMPORT SOCKET WINAPI WS2_32$socket(int, int, int);
WINBOF_IMPORT int    WINAPI WS2_32$bind(SOCKET, const SOCKADDR *, int);
WINBOF_IMPORT int    WINAPI WS2_32$listen(SOCKET, int);
WINBOF_IMPORT SOCKET WINAPI WS2_32$accept(SOCKET, SOCKADDR *, int *);
WINBOF_IMPORT int    WINAPI WS2_32$connect(SOCKET, const SOCKADDR *, int);
WINBOF_IMPORT int    WINAPI WS2_32$send(SOCKET, const char *, int, int);
WINBOF_IMPORT int    WINAPI WS2_32$recv(SOCKET, char *, int, int);
WINBOF_IMPORT int    WINAPI WS2_32$closesocket(SOCKET);
WINBOF_IMPORT int    WINAPI WS2_32$setsockopt(SOCKET, int, int, const char *, int);
WINBOF_IMPORT USHORT WINAPI WS2_32$htons(USHORT);
WINBOF_IMPORT ULONG  WINAPI WS2_32$inet_addr(const char *);
WINBOF_IMPORT int    WINAPI WS2_32$WSAGetLastError(void);

/* ---- OLE / COM coercion (OLE32) ------------------------------------------ */
typedef struct _GUID { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; } GUID;
typedef GUID IID;
typedef GUID CLSID;

#define COINIT_MULTITHREADED 0x0

WINBOF_IMPORT LONG WINAPI OLE32$CoInitializeEx(PVOID, DWORD);
WINBOF_IMPORT void WINAPI OLE32$CoUninitialize(void);

/* ---- KERNEL32 (threading + heap) ----------------------------------------- */
typedef DWORD (WINAPI *LPTHREAD_START_ROUTINE)(LPVOID);

WINBOF_IMPORT void   WINAPI KERNEL32$Sleep(DWORD);
WINBOF_IMPORT HANDLE WINAPI KERNEL32$GetProcessHeap(void);
WINBOF_IMPORT PVOID  WINAPI KERNEL32$HeapAlloc(HANDLE, DWORD, ULONG_PTR);
WINBOF_IMPORT BOOL   WINAPI KERNEL32$HeapFree(HANDLE, DWORD, PVOID);
WINBOF_IMPORT HANDLE WINAPI KERNEL32$CreateThread(PVOID, ULONG_PTR, LPTHREAD_START_ROUTINE, LPVOID, DWORD, DWORD *);
WINBOF_IMPORT DWORD  WINAPI KERNEL32$WaitForSingleObject(HANDLE, DWORD);
WINBOF_IMPORT BOOL   WINAPI KERNEL32$CloseHandle(HANDLE);

#define HEAP_ZERO_MEMORY 0x00000008
#define WAIT_TIMEOUT     0x00000102
#define INFINITE         0xFFFFFFFF

#endif /* RD_KRBRELAY_BOFDEFS_H */
