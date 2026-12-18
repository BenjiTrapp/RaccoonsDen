/* bofdefs.h — Beacon Object File declarations for the Sprint 3 process-ghosting
 * BOF. Shares the Raccoon's Den loader conventions (Win32/NT imports resolved by
 * the COFF loader as KERNEL32$Func / NTDLL$Func; see bof-src/telemetry/bofdefs.h).
 *
 * Windows-only COFF. Native-API heavy (NTDLL Nt/Rtl calls): creates a
 * delete-pending file, maps it as a SEC_IMAGE section, closes (deletes) the
 * file, then spawns a process from the now-fileless section.
 *
 * AUTHORIZED RED-TEAM TOOLING. Documented detection + rest-gaps in README.md.
 */
#ifndef RACCOON_GHOSTING_BOFDEFS_H
#define RACCOON_GHOSTING_BOFDEFS_H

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

BEACON_IMPORT void  BeaconDataParse(datap *parser, char *buffer, int size);
BEACON_IMPORT char *BeaconDataExtract(datap *parser, int *size);
BEACON_IMPORT void  BeaconPrintf(int type, const char *fmt, ...);

/* ---- NT types ------------------------------------------------------------ */
typedef void      *HANDLE;
typedef void      *PVOID;
typedef int        NTSTATUS;   /* 32-bit; STATUS_SUCCESS == 0, failure < 0 */
typedef unsigned long      ULONG;
typedef unsigned long long ULONG_PTR;
typedef unsigned long long SIZE_T;
typedef unsigned short     USHORT;
typedef unsigned short     WCHAR;
typedef int                BOOL;
typedef unsigned char      BOOLEAN;
typedef long long          LARGE_INTEGER;
typedef unsigned long      DWORD;
typedef unsigned long      ACCESS_MASK;

#define NT_SUCCESS(s) ((NTSTATUS)(s) >= 0)
#define NtCurrentProcess() ((HANDLE)(ULONG_PTR)-1)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING;

typedef struct {
    ULONG           Length;
    HANDLE          RootDirectory;
    UNICODE_STRING *ObjectName;
    ULONG           Attributes;
    PVOID           SecurityDescriptor;
    PVOID           SecurityQualityOfService;
} OBJECT_ATTRIBUTES;

typedef struct {
    union {
        NTSTATUS Status;
        PVOID    Pointer;
    } u;
    ULONG_PTR Information;
} IO_STATUS_BLOCK;

typedef struct {
    NTSTATUS  ExitStatus;
    PVOID     PebBaseAddress;
    ULONG_PTR AffinityMask;
    long      BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION;

/* FILE_DISPOSITION_INFORMATION (class 13) */
typedef struct {
    BOOLEAN DeleteFile;
} FILE_DISPOSITION_INFORMATION;

/* ---- Constants ----------------------------------------------------------- */
#define GENERIC_READ   0x80000000UL
#define GENERIC_WRITE  0x40000000UL
#define DELETE         0x00010000UL
#define SYNCHRONIZE    0x00100000UL

#define FILE_SHARE_READ  0x1
#define FILE_SHARE_WRITE 0x2

#define FILE_SUPERSEDE 0x0

#define FILE_SYNCHRONOUS_IO_NONALERT 0x20
#define FILE_NON_DIRECTORY_FILE      0x40

#define OBJ_CASE_INSENSITIVE 0x40

#define FileDispositionInformation 13
#define ProcessBasicInformation     0

#define SEC_IMAGE          0x01000000UL
#define PAGE_READONLY      0x02
#define PAGE_READWRITE     0x04
#define SECTION_ALL_ACCESS 0x000F001FUL

#define MEM_COMMIT  0x1000
#define MEM_RESERVE 0x2000

#define PROCESS_ALL_ACCESS 0x001FFFFFUL
#define THREAD_ALL_ACCESS  0x001FFFFFUL

#define RTL_USER_PROC_PARAMS_NORMALIZED 0x01

/* x64 PEB offsets */
#define PEB_IMAGE_BASE_OFF          0x10
#define PEB_PROCESS_PARAMETERS_OFF  0x20

/* RTL_USER_PROCESS_PARAMETERS.MaximumLength is the leading ULONG. */
#define RTLUPP_MAXLEN_OFF 0x00

/* PE parsing */
#define DOS_E_LFANEW_OFF 0x3C
/* from e_lfanew: Signature(4) + FileHeader(20) + OptionalHeader.AddressOfEntryPoint(16) */
#define NT_ENTRYPOINT_FROM_LFANEW 0x28

/* ---- NTDLL imports (resolved as NTDLL$Func by the COFF loader) ----------- */
WINBOF_IMPORT NTSTATUS NTDLL$NtCreateFile(HANDLE *FileHandle, ACCESS_MASK DesiredAccess,
    OBJECT_ATTRIBUTES *ObjectAttributes, IO_STATUS_BLOCK *IoStatusBlock,
    LARGE_INTEGER *AllocationSize, ULONG FileAttributes, ULONG ShareAccess,
    ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength);
WINBOF_IMPORT NTSTATUS NTDLL$NtSetInformationFile(HANDLE FileHandle,
    IO_STATUS_BLOCK *IoStatusBlock, PVOID FileInformation, ULONG Length, ULONG FileInformationClass);
WINBOF_IMPORT NTSTATUS NTDLL$NtWriteFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine,
    PVOID ApcContext, IO_STATUS_BLOCK *IoStatusBlock, PVOID Buffer, ULONG Length,
    LARGE_INTEGER *ByteOffset, ULONG *Key);
WINBOF_IMPORT NTSTATUS NTDLL$NtCreateSection(HANDLE *SectionHandle, ACCESS_MASK DesiredAccess,
    OBJECT_ATTRIBUTES *ObjectAttributes, LARGE_INTEGER *MaximumSize, ULONG SectionPageProtection,
    ULONG AllocationAttributes, HANDLE FileHandle);
WINBOF_IMPORT NTSTATUS NTDLL$NtClose(HANDLE Handle);
WINBOF_IMPORT NTSTATUS NTDLL$NtCreateProcessEx(HANDLE *ProcessHandle, ACCESS_MASK DesiredAccess,
    OBJECT_ATTRIBUTES *ObjectAttributes, HANDLE ParentProcess, ULONG Flags, HANDLE SectionHandle,
    HANDLE DebugPort, HANDLE ExceptionPort, ULONG JobMemberLevel);
WINBOF_IMPORT NTSTATUS NTDLL$NtQueryInformationProcess(HANDLE ProcessHandle,
    ULONG ProcessInformationClass, PVOID ProcessInformation, ULONG Length, ULONG *ReturnLength);
WINBOF_IMPORT NTSTATUS NTDLL$NtReadVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress,
    PVOID Buffer, SIZE_T Size, SIZE_T *NumberOfBytesRead);
WINBOF_IMPORT NTSTATUS NTDLL$NtWriteVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress,
    PVOID Buffer, SIZE_T Size, SIZE_T *NumberOfBytesWritten);
WINBOF_IMPORT NTSTATUS NTDLL$NtAllocateVirtualMemory(HANDLE ProcessHandle, PVOID *BaseAddress,
    ULONG_PTR ZeroBits, SIZE_T *RegionSize, ULONG AllocationType, ULONG Protect);
WINBOF_IMPORT NTSTATUS NTDLL$NtCreateThreadEx(HANDLE *ThreadHandle, ACCESS_MASK DesiredAccess,
    OBJECT_ATTRIBUTES *ObjectAttributes, HANDLE ProcessHandle, PVOID StartRoutine, PVOID Argument,
    ULONG CreateFlags, SIZE_T ZeroBits, SIZE_T StackSize, SIZE_T MaximumStackSize, PVOID AttributeList);
WINBOF_IMPORT NTSTATUS NTDLL$RtlCreateProcessParametersEx(PVOID *pProcessParameters,
    UNICODE_STRING *ImagePathName, UNICODE_STRING *DllPath, UNICODE_STRING *CurrentDirectory,
    UNICODE_STRING *CommandLine, PVOID Environment, UNICODE_STRING *WindowTitle,
    UNICODE_STRING *DesktopInfo, UNICODE_STRING *ShellInfo, UNICODE_STRING *RuntimeData, ULONG Flags);
WINBOF_IMPORT void NTDLL$RtlInitUnicodeString(UNICODE_STRING *DestinationString, const WCHAR *SourceString);

/* ---- NtCreateUserProcess fallback ---------------------------------------- *
 * When NtCreateProcessEx(section) is unavailable (STATUS_NOT_SUPPORTED — seen
 * under x64-on-ARM64 emulation and on some recent Win11 builds), we fall back to
 * NtCreateUserProcess, the fully-supported modern spawn primitive. It does NOT
 * accept a section handle — it opens an image by *path* — so the fallback keeps
 * the backing file on disk (with FILE_DELETE_ON_CLOSE + FILE_SHARE_DELETE) just
 * long enough for the kernel to map it, then closes the handle to delete it.
 * Weaker than pure ghosting (brief on-disk window at creation); see README.    */

/* PS_ATTRIBUTE_IMAGE_NAME = PsAttributeValue(PsAttributeImageName=5, in=TRUE). */
#define PS_ATTRIBUTE_IMAGE_NAME 0x20005
#define FILE_DELETE_ON_CLOSE    0x00001000UL
#define FILE_SHARE_DELETE       0x4

typedef struct _PS_ATTRIBUTE {
    ULONG_PTR Attribute;
    SIZE_T    Size;
    union {
        ULONG_PTR Value;
        PVOID     ValuePtr;
    };
    SIZE_T   *ReturnLength;
} PS_ATTRIBUTE;

typedef struct _PS_ATTRIBUTE_LIST {
    SIZE_T       TotalLength;
    PS_ATTRIBUTE Attributes[2];
} PS_ATTRIBUTE_LIST;

/* PS_CREATE_INFO — laid out per ntpsapi.h so sizeof matches the kernel's check.
 * State == 0 (PsCreateInitialState) on input; the union's SuccessState is the
 * largest arm and fixes the overall size. */
typedef struct _PS_CREATE_INFO {
    SIZE_T Size;
    ULONG  State;
    union {
        struct { ULONG InitFlags; ACCESS_MASK AdditionalFileAccess; } InitState;
        struct { HANDLE FileHandle; } FailSection;
        struct { USHORT DllCharacteristics; } ExeFormat;
        struct { HANDLE IFEOKey; } ExeName;
        struct {
            ULONG     OutputFlags;
            HANDLE    FileHandle;
            HANDLE    SectionHandle;
            ULONG_PTR UserProcessParametersNative;
            ULONG     UserProcessParametersWow64;
            ULONG     CurrentParameterFlags;
            ULONG_PTR PebAddressNative;
            ULONG     PebAddressWow64;
            ULONG_PTR ManifestAddress;
            ULONG     ManifestSize;
        } SuccessState;
    };
} PS_CREATE_INFO;

WINBOF_IMPORT NTSTATUS NTDLL$NtCreateUserProcess(HANDLE *ProcessHandle, HANDLE *ThreadHandle,
    ACCESS_MASK ProcessDesiredAccess, ACCESS_MASK ThreadDesiredAccess,
    OBJECT_ATTRIBUTES *ProcessObjectAttributes, OBJECT_ATTRIBUTES *ThreadObjectAttributes,
    ULONG ProcessFlags, ULONG ThreadFlags, PVOID ProcessParameters,
    PS_CREATE_INFO *CreateInfo, PS_ATTRIBUTE_LIST *AttributeList);

#endif /* RACCOON_GHOSTING_BOFDEFS_H */
