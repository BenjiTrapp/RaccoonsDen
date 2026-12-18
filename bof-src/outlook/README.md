# outlook-send — internal spear-phish via the Outlook COM object model

Sends **one** mail as the **logged-on user** by driving their own Outlook
profile through OLE Automation (the COM object model), then `Send()`. This is
**Primitiv 2** of the internal spear-phishing capability (MITRE **T1534**); the
default primitive is the pure-Go SMTP `spearphish` command (`pkg/mail`).

```
CoCreateInstance("Outlook.Application")   -> IDispatch *pApp   (DCOM: outlook.exe)
pApp.CreateItem(0 = olMailItem)           -> IDispatch *pMail
pMail.To = "cfo@corp.de; ..."             (';'-separated)
pMail.Subject = "..."
pMail.HTMLBody = "<html>…</html>"         (user's signature preserved)
pMail.Attachments.Add("C:\path\on\target")   (optional)
pMail.Send()
```

Late-binding only (`GetIDsOfNames` + `Invoke`), no typelib / `#import`, so the
object stays a clean freestanding COFF carrying only the Beacon API plus
`OLE32$` / `OLEAUT32$` / `KERNEL32$` externals.

## Why this over SMTP `spearphish`

| | `spearphish` (SMTP) | `outlook-send` (COM) |
|---|---|---|
| Sender | crafted `From:` over the org relay | the **real** logged-on user |
| Sent Items | ✗ not recorded | ✓ appears (real outlook.exe sent it) |
| Signature | ✗ none | ✓ user's configured signature |
| Needs SMTP relay | yes (:25/:587) | **no** — works where SMTP is blocked |
| Portability | any rascal (pure Go) | Windows-x64 + Outlook only |
| Loud IOC | non-mail-client SMTP connection | non-Outlook process binding Outlook COM |

## Build

```bash
./build.sh          # zig cc -target x86_64-windows-gnu → outlook-send.coff.x64.o
                    # copied to ../../pkg/bof/outlookbof/objs/
```

## Use (controller)

```
use <peerID>
outlook-send --to cfo@corp.de --template ceo-urgent --var CEOName="A. Vorstand" --var CompanyName=CORP
outlook-send --to admin@corp.de --subject "Q3" --body-file ./mail.html --attach "C:\Users\Public\Q3.pdf"
outlook-send templates      # list lures
outlook-send --to x@corp.de --template it-password-reset --preview   # render, do NOT send
```

`--attach` is a path **on the target** (Outlook opens it locally), not an
operator-local file. Recipients are named only, capped at 25 (P5 — no mass
phishing).

## Honest scope / rest-gaps

- **Interactive session required.** Needs a logged-on Outlook/MAPI profile. No
  profile / no session → `CoCreateInstance` or `CreateItem` fails and the BOF
  reports the `HRESULT` (it never claims a false success).
- **Programmatic-access guard NOT defeated.** Modern Outlook may show *"A
  program is trying to send mail on your behalf"* unless the AV/EDR marks
  Outlook trusted or the object-model guard is disabled by policy. This BOF does
  not bypass that prompt.
- **Loud.** A non-Outlook process instantiating the `Outlook.Application` COM
  server (and loading the Outlook object-model / MAPI DLLs) is a strong IOC.

## Detection

Paired rule: [`detection/sigma/outlook_com_automation.yml`](../../detection/sigma/outlook_com_automation.yml)
— a non-Office process loading the Outlook object model (`MSOUTL.OLB` /
`OLMAPI32.DLL` / `MAPI32.DLL`), plus a companion process-creation view for
`outlook.exe -Embedding` launched by an anomalous parent.

## Verification level

**Compile-verified** only. The COFF builds clean (externals limited to the
Beacon API + `OLE32$`/`OLEAUT32$`/`KERNEL32$`, no OPSEC-forbidden strings), but
it has **not** been detonated against a live Outlook profile — there is no
Windows/Outlook host in the build environment. The COM ABI (vtable layout,
`VARIANT` at 24 bytes on x64, `DISPPARAMS`, property-put named-arg convention)
is implemented to spec but unproven end-to-end.
