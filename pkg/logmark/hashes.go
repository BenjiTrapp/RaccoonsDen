package logmark

import "regexp"

// Hash detectors. These are net-new (pkg/harvest scrapes files, not free text).
// The structured formats (pwdump, NetNTLMv2, Kerberos, bcrypt) are self-identifying
// and marked unconditionally; the bare fixed-width hex shapes (raw NTLM/MD5, SHA)
// are ambiguous with ordinary IDs, so they only fire near a hash keyword.

var (
	// user:rid:LM:NT::: — secretsdump / pwdump output. Highly structured, so no
	// context gate. Group 0 (the whole line fragment) is marked.
	rePwdump = regexp.MustCompile(`\b[^\s:]+:\d+:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::`)

	// user::domain:serverchallenge:HMAC:blob — NetNTLMv2 (Responder / relay logs).
	reNetNTLMv2 = regexp.MustCompile(`\b[^\s:]+::[^\s:]*:[0-9a-fA-F]{16}:[0-9a-fA-F]{32}:[0-9a-fA-F]{16,}`)
	// The v1 form: user::domain:LM:NT:challenge.
	reNetNTLMv1 = regexp.MustCompile(`\b[^\s:]+::[^\s:]*:[0-9a-fA-F]{48}:[0-9a-fA-F]{48}:[0-9a-fA-F]{16}`)

	// Kerberos hashcat strings: $krb5tgs$, $krb5asrep$, $krb5pa$ (roast output).
	reKerberos = regexp.MustCompile(`\$krb5(?:tgs|asrep|pa)\$[0-9A-Za-z$*./+=:-]{20,}`)

	// bcrypt: $2a$/$2b$/$2y$ + cost + 22+31 base64 chars.
	reBcrypt = regexp.MustCompile(`\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}`)
	// sha512crypt / sha256crypt / md5crypt unix hashes.
	reUnixCrypt = regexp.MustCompile(`\$(?:1|5|6)\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{20,}`)

	// Bare fixed-width hex — only meaningful as a hash near a hash keyword.
	reHex32 = regexp.MustCompile(`\b[0-9a-fA-F]{32}\b`)
	reHex64 = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)
	reHex40 = regexp.MustCompile(`\b[0-9a-fA-F]{40}\b`)

	// hashContextRe gates the bare-hex detectors: a fixed-width hex string is only
	// treated as a credential hash when the surrounding text says so.
	hashContextRe = regexp.MustCompile(`(?i)\b(nt|lm|ntlm|hash|md5|sha-?(1|256|512)|digest|pwd?hash|password[ _-]?hash|checksum)\b`)
)

// nearHashKeyword rejects a bare-hex match unless the line also mentions a hash
// keyword. Digests and IDs share the same shape, so this suppresses the flood of
// false positives from ordinary logs.
func nearHashKeyword(text string, _ []string) bool {
	return !hashContextRe.MatchString(text)
}

func hashDetectors() []detector {
	return []detector{
		{re: rePwdump, category: CategoryHash, kind: "ntlm_pwdump", reason: "NTLM hash (pwdump)"},
		{re: reNetNTLMv2, category: CategoryHash, kind: "netntlmv2", reason: "NetNTLMv2 response"},
		{re: reNetNTLMv1, category: CategoryHash, kind: "netntlmv1", reason: "NetNTLMv1 response"},
		{re: reKerberos, category: CategoryHash, kind: "kerberos", reason: "Kerberos roast hash"},
		{re: reBcrypt, category: CategoryHash, kind: "bcrypt", reason: "bcrypt hash"},
		{re: reUnixCrypt, category: CategoryHash, kind: "unix_crypt", reason: "unix crypt(3) hash"},
		{re: reHex64, category: CategoryHash, kind: "sha256", reason: "SHA-256 hash", reject: nearHashKeyword},
		{re: reHex40, category: CategoryHash, kind: "sha1", reason: "SHA-1 hash", reject: nearHashKeyword},
		{re: reHex32, category: CategoryHash, kind: "ntlm_md5", reason: "NTLM/MD5 hash", reject: nearHashKeyword},
	}
}
