package dpapi

// RestGaps returns the honest list of what this offline DPAPI decryptor does and
// does NOT do — the Honesty-Contract surface for the feature. Callers (the
// controller `dpapi` command) print this so operators never over-trust it.
//
// What IS implemented (pure-Go, offline, KAT-verified via round-trip vectors):
//   - Masterkey unlock: password, NT hash, local SHA-1 hash, DPAPI_SYSTEM LSA
//     secret half, and the AD domain backup RSA private key.
//   - DPAPI blobs (CryptProtectData, Win7+ scheme) with optional entropy and
//     integrity-signature verification.
//   - Chromium os_crypt: Local State key recovery + v10/v11 AES-256-GCM values.
//   - Windows Credential Manager credential files (CREDENTIAL_BLOB).
//
// Every function takes raw bytes and returns raw bytes, so nothing here ever
// touches a live Windows host or calls CryptUnprotectData. On-target work is
// limited to the quiet, no-decrypt harvest collector (pkg/harvest, dpapi.go),
// which only locates and exfils artifacts for offline processing (OpSec).
func RestGaps() []string {
	return []string{
		"KAT-verified via round-trip vectors, NOT yet verified against real Windows-produced artifacts (no Windows host on the dev bench).",
		"DPAPI-NG / CNG protection descriptors (SID://, group keys, LAPSv2) are NOT implemented — CryptProtectData only.",
		"Windows Hello / TPM-bound keys and virtualization-based (Credential Guard) secrets cannot be recovered offline.",
		"Vault files (.vpol/.vcrd) and CREDHIST chains are located by the collector but not parsed/decoded here (rest-gap).",
		"BackupKey subsection of masterkey files is located, not decoded.",
		"Chromium App-Bound Encryption (v20) needs the separate app-bound key and is not supported offline.",
		"Domain-backup unlock expects a standard RSA private key (PEM/PKCS1/PKCS8); PVK/LSA-backup-blob parsing is the operator's step.",
		"KeePass/SCCM/WiFi/RDP artifact wrappers are out of scope — feed their inner DPAPI blob to Blob.Decrypt directly.",
	}
}
