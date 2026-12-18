package mail

// RestGaps is the honesty contract for the internal spear-phishing send
// primitive: what this package does NOT do, or does only best-effort. Surfaced
// in the controller help, the wiki, and the docs.
func RestGaps() []string {
	return []string{
		"SMTP-only: this delivers over the target's SMTP relay (net/smtp). It does NOT place the mail in the compromised user's Sent Items and does NOT attach the user's Outlook signature — use the outlook-send BOF (Outlook COM / MAPI) when Sent-folder presence or the signature matter, or when SMTP 25/587 is blocked.",
		"From-identity is operator-supplied. Set --from to the compromised user's real address (known from prior recon). Without it the rascal derives a best-effort <os-username>@<discovered-domain>, which is often WRONG (login name != mail local-part, e.g. mmuster vs max.mustermann) — a documented rest-gap.",
		"Autodiscover v2 for SMTP is best-effort: most tenants do not expose an SMTP endpoint via autodiscover.json, so discovery usually resolves through the MX record or the exchange/smtp/mail.<domain> defaults instead. A manual --smtp-relay host:port always wins.",
		"STARTTLS is opportunistic and the relay cert is NOT verified (InsecureSkipVerify) — this is transport opportunism to a trusted internal relay, not a trust decision. No fallback to implicit TLS (465).",
		"An internal SMTP client that is not a known mail client can stand out in relay/EDR telemetry (process making a :25/:587 connection). Mitigated by EHLO-ing the target's real hostname, but the process-level network IOC remains (paired: detection/sigma/internal_spearphish_smtp.yml).",
		"Advanced mail gateways (Proofpoint/Mimecast) may inspect INTERNAL traffic too and block executable attachments. Prefer a link (--var ResetLink=…) or a password-protected .zip (password in the body) over a bare .exe attachment.",
		"No open-relay / no-auth is assumed only for internal port-25 relays; a submission relay needing SMTP-AUTH is out of scope here (no credential handling on this path).",
		"Targeted primitive by design (P5): the caller passes explicitly named recipients with a hard recipient cap. There is intentionally no recipient-list/CSV import, no scheduling, and no tracking pixels/campaign engine.",
	}
}
