package loot

// CERTIFICATES — what one can authenticate as, and until when.
//
// WHY A CERTIFICATE IS DIFFERENT FROM EVERY OTHER PIECE OF LOOT. A password is
// a password: you have it or you do not. A certificate is a bundle of claims
// that is only useful if three independent things happen to line up:
//
//   - it has an EKU that lets it AUTHENTICATE (client auth, smart-card logon,
//     PKINIT). A code-signing certificate from the same CA is worthless for
//     logging in, and looks identical in a list of "certificates";
//   - the identity it claims is in the SAN, not the subject. Active Directory
//     maps a certificate to an account by its UPN or DNS SAN, so a certificate
//     whose CN says "Administrator" and whose SAN says nothing authenticates as
//     NOBODY;
//   - it is inside its validity window, and the private key is present.
//
// So the useful question is never "do we have a certificate" but "what can this
// one do, as whom, and for how long" — and all four answers are in the DER.
// This file reads them out.
//
// IT DOES NOT VERIFY A CHAIN. Verification needs the issuing CA's certificate
// and a trust decision, and neither is loot. What matters operationally is what
// the certificate CLAIMS and whether a domain controller will map it — a chain
// this tool could not verify may still be perfectly valid to the DC that issued
// it.

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Extended key usage OIDs that make a certificate usable to authenticate AS the
// subject. The three Microsoft ones are the reason a parsed certificate cannot
// just be asked `ExtKeyUsageClientAuth`: Go knows the standard one and not
// smart-card logon, PKINIT or Any Purpose.
var authEKUOIDs = map[string]string{
	"1.3.6.1.5.5.7.3.2":      "Client Authentication",
	"1.3.6.1.4.1.311.20.2.2": "Smart Card Logon",
	"1.3.6.1.5.2.3.4":        "PKINIT Client Authentication",
	"2.5.29.37.0":            "Any Purpose",
	"1.3.6.1.4.1.311.20.2.1": "Certificate Request Agent",
}

// otherEKUNames are the ones worth naming so a certificate that CANNOT
// authenticate says what it is for instead of showing an OID.
var otherEKUNames = map[string]string{
	"1.3.6.1.5.5.7.3.1":        "Server Authentication",
	"1.3.6.1.5.5.7.3.3":        "Code Signing",
	"1.3.6.1.5.5.7.3.4":        "Email Protection",
	"1.3.6.1.5.5.7.3.8":        "Time Stamping",
	"1.3.6.1.5.5.7.3.9":        "OCSP Signing",
	"1.3.6.1.4.1.311.10.3.4":   "Encrypting File System",
	"1.3.6.1.4.1.311.10.3.4.1": "File Recovery",
	"1.3.6.1.4.1.311.21.5":     "Private Key Archival",
	"1.3.6.1.4.1.311.21.6":     "Key Recovery Agent",
	"1.3.6.1.4.1.311.10.3.12":  "Document Signing",
}

// oidUPN is the otherName type that carries a userPrincipalName in a SAN. It is
// THE field Active Directory maps a certificate to an account by — and Go's
// x509 package does not parse it, because it is a Microsoft extension to
// otherName. Without reading it by hand, a certificate issued for a domain user
// looks like it claims nothing.
var oidUPN = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}

// Certificate is a parsed certificate and what it is good for.
type Certificate struct {
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
	Serial  string `json:"serial"`
	// UPNs are the userPrincipalName SANs — the identities a domain controller
	// will map this certificate to.
	UPNs []string `json:"upns,omitempty"`
	DNS  []string `json:"dns,omitempty"`
	// EKUs, named where a name is known and shown as an OID where not.
	EKUs []string `json:"ekus,omitempty"`
	// AuthEKU is the authenticating EKU, if any. Empty means this certificate
	// cannot be used to log in, whatever else it says.
	AuthEKU   string    `json:"auth_eku,omitempty"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	HasKey    bool      `json:"has_key"`
	// CanAuthenticate is the single answer an operator wants, and it is the
	// conjunction of all the conditions rather than any one of them.
	CanAuthenticate bool `json:"can_authenticate"`
	// Why explains the verdict either way, because "no" without a reason sends
	// the operator looking at the wrong thing.
	Why []string `json:"why"`
}

// ParseCertificate reads a certificate out of PEM or raw DER.
//
// A PRIVATE KEY IN THE SAME PEM SETS HasKey. A certificate without its key
// cannot authenticate at all, and that is the single most common reason a
// "we have a certificate" turns out to be nothing — so it is checked here
// rather than assumed.
func ParseCertificate(data []byte) (Certificate, error) {
	var der []byte
	var hasKey bool

	rest := data
	for {
		block, more := pem.Decode(rest)
		if block == nil {
			break
		}
		switch {
		case block.Type == "CERTIFICATE" && der == nil:
			der = block.Bytes
		case strings.Contains(block.Type, "PRIVATE KEY"):
			hasKey = true
		}
		rest = more
	}
	if der == nil {
		// Not PEM: try raw DER. A .cer from a Windows host is usually DER.
		der = data
	}

	c, err := x509.ParseCertificate(der)
	if err != nil {
		return Certificate{}, fmt.Errorf("not a certificate (tried PEM then raw DER): %w", err)
	}

	out := Certificate{
		Subject:   nameOf(c.Subject),
		Issuer:    nameOf(c.Issuer),
		Serial:    c.SerialNumber.Text(16),
		DNS:       c.DNSNames,
		NotBefore: c.NotBefore,
		NotAfter:  c.NotAfter,
		HasKey:    hasKey,
	}

	// EKUs. Go splits them into the ones it knows and the ones it does not, and
	// the Microsoft ones that matter are always in the second list.
	seen := map[string]bool{}
	addEKU := func(oid string) {
		if seen[oid] {
			return
		}
		seen[oid] = true
		if n, ok := authEKUOIDs[oid]; ok {
			out.EKUs = append(out.EKUs, n)
			if out.AuthEKU == "" {
				out.AuthEKU = n
			}
			return
		}
		if n, ok := otherEKUNames[oid]; ok {
			out.EKUs = append(out.EKUs, n)
			return
		}
		// SHOWN AS AN OID RATHER THAN DROPPED. An EKU nobody named is still a
		// capability, and hiding it would make a certificate look narrower than
		// it is.
		out.EKUs = append(out.EKUs, oid)
	}
	for _, e := range c.ExtKeyUsage {
		addEKU(stdEKUToOID(e))
	}
	for _, e := range c.UnknownExtKeyUsage {
		addEKU(e.String())
	}
	// NO EKU EXTENSION AT ALL MEANS ANY PURPOSE. An empty list is not a
	// restriction — it is the absence of one, and such a certificate
	// authenticates. Treating it as "cannot authenticate" is the mistake that
	// hides the broadest certificates there are.
	if len(out.EKUs) == 0 {
		out.EKUs = append(out.EKUs, "none — unrestricted (any purpose)")
		out.AuthEKU = "no EKU restriction at all"
	}

	out.UPNs = upnSANs(c)

	// ── the verdict ──────────────────────────────────────────────────────
	now := time.Now()
	switch {
	case out.AuthEKU == "":
		out.Why = append(out.Why, "NO authenticating EKU: this certificate cannot be "+
			"used to log in as anybody, whatever its subject says. It is for "+
			strings.Join(out.EKUs, ", ")+".")
	default:
		out.Why = append(out.Why, "authenticating EKU present: "+out.AuthEKU)
	}
	if len(out.UPNs) == 0 && len(out.DNS) == 0 {
		out.Why = append(out.Why, "NO UPN OR DNS SAN. Active Directory maps a certificate "+
			"to an account by its subject alternative name, not by its CN — a "+
			"certificate with none authenticates as nobody, however convincing the "+
			"subject looks.")
	} else if len(out.UPNs) > 0 {
		out.Why = append(out.Why, "claims the identity "+strings.Join(out.UPNs, ", ")+
			" via a UPN SAN, which is what a domain controller maps")
	} else {
		out.Why = append(out.Why, "claims only DNS name(s) "+strings.Join(out.DNS, ", ")+
			" — enough for a machine account, not for a user")
	}
	if !out.HasKey {
		out.Why = append(out.Why, "NO PRIVATE KEY alongside it. A certificate without its "+
			"key proves nothing; this is the most common reason \"we have a certificate\" "+
			"turns out to be nothing.")
	}
	switch {
	case now.Before(out.NotBefore):
		out.Why = append(out.Why, fmt.Sprintf("NOT YET VALID — valid from %s",
			out.NotBefore.Format("2006-01-02")))
	case now.After(out.NotAfter):
		out.Why = append(out.Why, fmt.Sprintf("EXPIRED on %s",
			out.NotAfter.Format("2006-01-02")))
	default:
		d := int(out.NotAfter.Sub(now).Hours() / 24)
		out.Why = append(out.Why, fmt.Sprintf("valid for another %d day(s), until %s",
			d, out.NotAfter.Format("2006-01-02")))
	}

	out.CanAuthenticate = out.AuthEKU != "" && out.HasKey &&
		(len(out.UPNs) > 0 || len(out.DNS) > 0) &&
		!now.Before(out.NotBefore) && !now.After(out.NotAfter)
	return out, nil
}

// upnSANs reads the userPrincipalName otherName entries out of the SAN
// extension by hand.
//
// GO DOES NOT PARSE THEM. crypto/x509 handles DNS, email, IP and URI SANs and
// discards otherName — and the UPN is an otherName. So a certificate issued to
// a domain user comes out of ParseCertificate with no identity at all unless
// this runs, which is exactly the "looks right, is useless" failure this
// package is built to avoid.
func upnSANs(c *x509.Certificate) []string {
	var out []string
	for _, ext := range c.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) { // subjectAltName
			continue
		}
		// The layout, confirmed against a certificate built for the purpose
		// rather than from memory:
		//
		//   30 1d                    SEQUENCE (GeneralNames)
		//     a0 1b                  [0] otherName
		//       06 0a 2b 06 ... 03   OBJECT IDENTIFIER 1.3.6.1.4.1.311.20.2.3
		//       a0 0d                [0] EXPLICIT
		//         0c 0b 75 40 ...    UTF8String "u@corp.test"
		//
		// There is NO extra SEQUENCE around the otherName's two fields, which
		// is why unmarshalling them into a Go struct — the obvious approach —
		// silently matched nothing and every certificate came back claiming no
		// identity at all.
		var seq asn1.RawValue
		if _, err := asn1.Unmarshal(ext.Value, &seq); err != nil {
			continue
		}
		rest := seq.Bytes
		for len(rest) > 0 {
			var gn asn1.RawValue
			var err error
			rest, err = asn1.Unmarshal(rest, &gn)
			if err != nil {
				break
			}
			// otherName is [0] of GeneralName.
			if gn.Class != asn1.ClassContextSpecific || gn.Tag != 0 {
				continue
			}
			var oid asn1.ObjectIdentifier
			after, err := asn1.Unmarshal(gn.Bytes, &oid)
			if err != nil || !oid.Equal(oidUPN) {
				continue
			}
			// The [0] EXPLICIT wrapper, then the string inside it.
			var wrap asn1.RawValue
			if _, err := asn1.Unmarshal(after, &wrap); err != nil {
				continue
			}
			var upn string
			if _, err := asn1.Unmarshal(wrap.Bytes, &upn); err == nil && upn != "" {
				out = append(out, upn)
				continue
			}
			// Some issuers put an IA5String or a raw string there. Taking the
			// bytes is better than dropping an identity, and it is bounded by
			// the wrapper's own length.
			if len(wrap.Bytes) > 2 {
				out = append(out, string(wrap.Bytes[2:]))
			}
		}
	}
	sort.Strings(out)
	return out
}

func nameOf(n pkix.Name) string {
	if s := n.String(); s != "" {
		return s
	}
	return "(empty)"
}

// stdEKUToOID maps the handful Go names back to their OIDs so both lists can be
// treated the same way.
func stdEKUToOID(e x509.ExtKeyUsage) string {
	switch e {
	case x509.ExtKeyUsageAny:
		return "2.5.29.37.0"
	case x509.ExtKeyUsageServerAuth:
		return "1.3.6.1.5.5.7.3.1"
	case x509.ExtKeyUsageClientAuth:
		return "1.3.6.1.5.5.7.3.2"
	case x509.ExtKeyUsageCodeSigning:
		return "1.3.6.1.5.5.7.3.3"
	case x509.ExtKeyUsageEmailProtection:
		return "1.3.6.1.5.5.7.3.4"
	case x509.ExtKeyUsageTimeStamping:
		return "1.3.6.1.5.5.7.3.8"
	case x509.ExtKeyUsageOCSPSigning:
		return "1.3.6.1.5.5.7.3.9"
	default:
		return fmt.Sprintf("std-eku-%d", int(e))
	}
}

// CertificateHonesty states what a parsed certificate does not tell you.
func CertificateHonesty() []string {
	return []string{
		"NO CHAIN IS VERIFIED. Verification needs the issuing CA's certificate and a " +
			"trust decision, and neither is loot. What matters operationally is what the " +
			"certificate CLAIMS and whether a DC will map it — a chain this tool cannot " +
			"verify may be perfectly valid to the CA that issued it.",
		"A UPN SAN is read by hand because crypto/x509 DISCARDS otherName entries, and " +
			"the UPN is an otherName. Without that a certificate issued to a domain user " +
			"would appear to claim no identity at all.",
		"\"Can authenticate\" is the conjunction of four things: an authenticating EKU, " +
			"a UPN or DNS SAN, the private key, and the validity window. Any one missing " +
			"makes the certificate useless for logging in, and the reason is listed.",
		"Strong certificate mapping (KB5014754) can reject a certificate this tool calls " +
			"usable: a DC in full enforcement requires the SID security extension, which " +
			"a certificate from an ESC9 template deliberately lacks. That is a property " +
			"of the DC's configuration, not of the certificate.",
	}
}
