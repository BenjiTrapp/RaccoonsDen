/* bofdefs.h — outlook-send BOF (internal spear-phish via Outlook COM).
 *
 * Drives the compromised user's own Outlook profile through the OLE Automation
 * (IDispatch late-binding) COM interface to compose and Send() a mail item:
 *
 *   CoCreateInstance("Outlook.Application")  -> IDispatch *pApp
 *   pApp.CreateItem(0 = olMailItem)          -> IDispatch *pMail
 *   pMail.To / .Subject / .HTMLBody = ...
 *   pMail.Attachments.Add(path)              (optional)
 *   pMail.Send()
 *
 * WHY THIS EXISTS (vs. the pkg/mail SMTP `spearphish` command): the message is
 * sent by the real outlook.exe on behalf of the logged-on user, so it (a) lands
 * in the user's Sent Items, (b) carries the user's configured signature, and
 * (c) needs NO SMTP relay — it works even where direct :25/:587 is blocked.
 * The trade-off is the loud IOC: a non-Outlook process instantiating the
 * Outlook.Application COM server (see detection/sigma/outlook_com_automation.yml).
 *
 * HONEST SCOPE / rest-gaps (see README.md):
 *  - Requires an interactive session with an Outlook profile already logged on
 *    (MAPI). No profile / no session => CoCreateInstance or CreateItem fails and
 *    the BOF reports the HRESULT rather than pretending success.
 *  - Modern Outlook shows the "A program is trying to send mail on your behalf"
 *    Programmatic-Access guard UNLESS the AV/EDR marks Outlook trusted or the
 *    object-model guard is disabled by policy. This BOF does not defeat that
 *    prompt; it is a documented rest-gap.
 *  - Late-binding via IDispatch only (no #import / typelib) so the object stays
 *    a clean freestanding COFF carrying only Beacon + ole32$/oleaut32$/kernel32$
 *    externals.
 *
 * Windows-x64 only. AUTHORIZED RED-TEAM USE ONLY.
 */
#ifndef OUTLOOK_SEND_BOFDEFS_H
#define OUTLOOK_SEND_BOFDEFS_H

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
BEACON_IMPORT int   BeaconDataInt(datap *parser);
BEACON_IMPORT char *BeaconDataExtract(datap *parser, int *size);
BEACON_IMPORT void  BeaconPrintf(int type, const char *fmt, ...);

/* ---- Win32 base types ---------------------------------------------------- */
typedef void          *PVOID;
typedef void          *HANDLE;
typedef int            BOOL;
typedef unsigned long  DWORD;      /* LLP64: 32-bit */
typedef long           LONG;       /* 32-bit */
typedef long           HRESULT;    /* 32-bit */
typedef unsigned long  ULONG;      /* 32-bit */
typedef unsigned int   UINT;
typedef unsigned short WCHAR;      /* OLECHAR — UTF-16 on Windows */
typedef WCHAR          OLECHAR;
typedef OLECHAR       *BSTR;
typedef OLECHAR       *LPOLESTR;
typedef const OLECHAR *LPCOLESTR;
typedef LONG           DISPID;
typedef DWORD          LCID;

#define S_OK            0L
#define CP_UTF8         65001
#define LOCALE_USER_DEFAULT 0x0400

/* COINIT / CLSCTX */
#define COINIT_APARTMENTTHREADED  0x2
#define CLSCTX_ALL                0x17   /* INPROC|INPROC_HANDLER|LOCAL|REMOTE */

/* IDispatch::Invoke flags + property-put named DISPID */
#define DISPATCH_METHOD           0x1
#define DISPATCH_PROPERTYGET      0x2
#define DISPATCH_PROPERTYPUT      0x4
#define DISPID_PROPERTYPUT        (-3)

/* VARTYPEs used here */
#define VT_EMPTY    0
#define VT_I4       3
#define VT_BSTR     8
#define VT_DISPATCH 9

/* ---- GUID / IID ---------------------------------------------------------- */
typedef struct _GUID {
    u32 Data1;
    u16 Data2;
    u16 Data3;
    u8  Data4[8];
} GUID;
typedef GUID IID;
typedef GUID CLSID;
typedef const GUID *REFGUID;
typedef const IID  *REFIID;
typedef const CLSID *REFCLSID;

/* ---- VARIANT (x64: 24 bytes) --------------------------------------------- */
typedef struct tagVARIANT {
    u16 vt;
    u16 wReserved1;
    u16 wReserved2;
    u16 wReserved3;
    union {
        long long   llVal;
        LONG        lVal;
        int         intVal;
        BSTR        bstrVal;
        void       *pdispVal;
        void       *byref;
    } u;
} VARIANT;
typedef VARIANT VARIANTARG;

/* ---- DISPPARAMS / EXCEPINFO --------------------------------------------- */
typedef struct tagDISPPARAMS {
    VARIANTARG *rgvarg;
    DISPID     *rgdispidNamedArgs;
    UINT        cArgs;
    UINT        cNamedArgs;
} DISPPARAMS;

typedef struct tagEXCEPINFO {
    u16   wCode;
    u16   wReserved;
    BSTR  bstrSource;
    BSTR  bstrDescription;
    BSTR  bstrHelpFile;
    DWORD dwHelpContext;
    PVOID pvReserved;
    PVOID pfnDeferredFillIn;
    DWORD scode;
} EXCEPINFO;

/* ---- IDispatch vtable (late binding) ------------------------------------ */
typedef struct IDispatch IDispatch;
typedef struct IDispatchVtbl {
    HRESULT (*QueryInterface)(IDispatch *, REFIID, void **);
    ULONG   (*AddRef)(IDispatch *);
    ULONG   (*Release)(IDispatch *);
    HRESULT (*GetTypeInfoCount)(IDispatch *, UINT *);
    HRESULT (*GetTypeInfo)(IDispatch *, UINT, LCID, void **);
    HRESULT (*GetIDsOfNames)(IDispatch *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (*Invoke)(IDispatch *, DISPID, REFIID, LCID, u16 /*WORD wFlags*/,
                      DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
} IDispatchVtbl;
struct IDispatch { IDispatchVtbl *lpVtbl; };

/* ---- COM + string imports (resolved as DLL$Func by the COFF loader) ------ */
WINBOF_IMPORT HRESULT OLE32$CoInitializeEx(PVOID reserved, DWORD coInit);
WINBOF_IMPORT void    OLE32$CoUninitialize(void);
WINBOF_IMPORT HRESULT OLE32$CLSIDFromProgID(LPCOLESTR progId, CLSID *clsid);
WINBOF_IMPORT HRESULT OLE32$CoCreateInstance(REFCLSID clsid, PVOID outer, DWORD ctx, REFIID iid, void **out);

WINBOF_IMPORT BSTR    OLEAUT32$SysAllocString(const OLECHAR *psz);
WINBOF_IMPORT void    OLEAUT32$SysFreeString(BSTR bstr);
WINBOF_IMPORT void    OLEAUT32$VariantInit(VARIANT *v);
WINBOF_IMPORT HRESULT OLEAUT32$VariantClear(VARIANT *v);

WINBOF_IMPORT int     KERNEL32$MultiByteToWideChar(u32 cp, DWORD flags, const char *mb, int mbLen, WCHAR *wc, int wcLen);
WINBOF_IMPORT PVOID   KERNEL32$GetProcessHeap(void);
WINBOF_IMPORT PVOID   KERNEL32$HeapAlloc(PVOID heap, DWORD flags, u64 bytes);
WINBOF_IMPORT BOOL    KERNEL32$HeapFree(PVOID heap, DWORD flags, PVOID mem);

#endif /* OUTLOOK_SEND_BOFDEFS_H */
