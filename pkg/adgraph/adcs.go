package adgraph

// ADCS — WHICH CERTIFICATE TEMPLATE LETS YOU BECOME SOMEBODY ELSE.
//
// The `cert-templates` preset in this project has carried an admission since it
// was written: it "does NOT classify ESC1-8, it dumps the attributes you reason
// over". That was honest and it was also a gap — the attributes are a dozen
// bitmasks and a list of OIDs, and nobody reasons over those by eye on a real
// domain with forty templates.
//
// WHAT THIS IS ADAPTED FROM. The classification itself is well-trodden ground:
// SpecterOps' original ESC paper, PSPKIAudit, Certipy's `find`. The constants
// below were verified against Certipy's own constants.py rather than written
// from memory, because a flag value one bit off produces a confident
// misclassification — exactly the failure mode this project keeps finding.
//
// WHY IT IS WORTH REIMPLEMENTING RATHER THAN WRAPPING. Certipy is a Python tool
// that binds to the directory itself. The vantage point here is an implant that
// already holds an LDAP connection and a controller that analyses what came
// back — so the classification is a PURE FUNCTION over attributes and a parsed
// security descriptor. That is the only form in which "this template is ESC1"
// can be tested instead of demonstrated.
//
// THE DIVISION THAT MATTERS. A template is ESC1 when two independent things are
// true: its own CONFIGURATION allows an enrollee-supplied subject with an
// authentication EKU and no approval gate, and SOMEBODY UNPRIVILEGED MAY ENROLL
// in it. The first is readable from the attributes. The second lives in the
// template's DACL and may not have come back at all. Collapsing them would
// produce either a wall of theoretical findings or a silent miss, so every
// finding says which half it knows.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// msPKI-Certificate-Name-Flag. Verified against Certipy constants.py.
const (
	certNameEnrolleeSuppliesSubject = 0x00000001
	certNameSubjectAltRequireDomain = 0x00400000
	certNameSubjectAltRequireSPN    = 0x00800000
	certNameSubjectAltRequireUPN    = 0x02000000
	certNameSubjectAltRequireDNS    = 0x08000000
)

// msPKI-Enrollment-Flag.
const (
	enrollPendAllRequests     = 0x00000002 // manager approval
	enrollNoSecurityExtension = 0x00080000 // NO_SECURITY_EXTENSION — ESC9
)

// Extended key usages that make a certificate usable to AUTHENTICATE as the
// subject. Without one of these an enrollee-supplied subject is not an
// impersonation primitive, which is why ESC1 is not simply "subject supplied".
var authEKUs = map[string]string{
	"1.3.6.1.5.5.7.3.2":      "Client Authentication",
	"1.3.6.1.4.1.311.20.2.2": "Smart Card Logon",
	"1.3.6.1.5.2.3.4":        "PKINIT Client Authentication",
	"2.5.29.37.0":            "Any Purpose",
	"1.3.6.1.4.1.311.20.2.1": "Certificate Request Agent",
}

const (
	ekuAnyPurpose          = "2.5.29.37.0"
	ekuCertificateReqAgent = "1.3.6.1.4.1.311.20.2.1"
	ekuClientAuth          = "1.3.6.1.5.5.7.3.2"
	ekuSmartCardLogon      = "1.3.6.1.4.1.311.20.2.2"
	ekuPKINITClientAuth    = "1.3.6.1.5.2.3.4"
)

// ESC is one classification of one template or CA.
type ESC struct {
	// Name is the short label an operator recognises: "ESC1", "ESC4", …
	Name     string `json:"name"`
	Object   string `json:"object"`
	Severity string `json:"severity"` // critical | high | note
	// What the configuration says, in words.
	Why string `json:"why"`
	// Enrollees are the trustees that may enroll, where the DACL was readable.
	Enrollees []string `json:"enrollees,omitempty"`
	// EnrolleesKnown separates "nobody unprivileged may enroll" from "the DACL
	// did not come back". Those two look identical in a finding list and mean
	// opposite things.
	EnrolleesKnown bool `json:"enrollees_known"`
}

// templateAttr reads one attribute case-insensitively.
func templateAttr(attrs map[string][]string, name string) []string {
	for k, v := range attrs {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

func templateFirst(attrs map[string][]string, name string) string {
	if v := templateAttr(attrs, name); len(v) > 0 {
		return v[0]
	}
	return ""
}

func templateInt(attrs map[string][]string, name string) (int64, bool) {
	s := strings.TrimSpace(templateFirst(attrs, name))
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// enrollmentRights reads who may enroll out of a template's DACL.
//
// Enrolment is an EXTENDED RIGHT, not a property write: the Certificate-
// Enrollment and Certificate-AutoEnrollment GUIDs, or CONTROL_ACCESS with no
// GUID at all (which grants every extended right including those two), or
// GenericAll. Looking only for the named GUIDs would miss the broadest grants
// there are.
func enrollmentRights(sd SecurityDescriptor) []string {
	var out []string
	seen := map[string]bool{}
	for _, ace := range sd.ACEs {
		if !ace.Allow {
			continue
		}
		var grants bool
		switch {
		case ace.Mask&rightGenericAll != 0:
			grants = true
		case ace.Mask&rightControlAccess != 0 && ace.ObjectType == "":
			grants = true
		case ace.Mask&rightControlAccess != 0 &&
			(ace.ObjectType == "0e10c968-78fb-11d2-90d4-00c04f79dc55" ||
				ace.ObjectType == "a05b8cc2-17bc-4802-a710-e7c15ab866a2"):
			grants = true
		}
		if !grants {
			continue
		}
		who := ace.Name
		if who == "" {
			who = ace.Trustee
		}
		if !seen[who] {
			seen[who] = true
			out = append(out, who)
		}
	}
	return out
}

// unprivilegedEnrollees filters an enrollee list down to the ones that matter.
//
// Every template grants enrolment to Domain Admins and Enterprise Admins; a
// finding that lists them is a finding about nothing. What makes a template
// exploitable is a broad or ordinary principal being able to enroll.
func unprivilegedEnrollees(sd SecurityDescriptor) []string {
	var out []string
	for _, ace := range sd.ACEs {
		if !ace.Allow || isExpectedPrivileged(ace.Trustee) {
			continue
		}
		var grants bool
		switch {
		case ace.Mask&rightGenericAll != 0:
			grants = true
		case ace.Mask&rightControlAccess != 0 && ace.ObjectType == "":
			grants = true
		case ace.Mask&rightControlAccess != 0 &&
			(ace.ObjectType == "0e10c968-78fb-11d2-90d4-00c04f79dc55" ||
				ace.ObjectType == "a05b8cc2-17bc-4802-a710-e7c15ab866a2"):
			grants = true
		}
		if !grants {
			continue
		}
		who := ace.Name
		if who == "" {
			who = ace.Trustee
		}
		out = append(out, who)
	}
	return out
}

// ClassifyTemplate decides what a certificate template is good for.
//
// sd may be the zero value: a bind without READ_CONTROL on the template gets no
// descriptor, and the classification then reports the CONFIGURATION findings
// with EnrolleesKnown=false rather than pretending nobody can enroll.
func ClassifyTemplate(name string, attrs map[string][]string, sd SecurityDescriptor) []ESC {
	var out []ESC

	nameFlag, haveNameFlag := templateInt(attrs, "msPKI-Certificate-Name-Flag")
	enrollFlag, _ := templateInt(attrs, "msPKI-Enrollment-Flag")
	raSigs, _ := templateInt(attrs, "msPKI-RA-Signature")

	ekus := templateAttr(attrs, "pKIExtendedKeyUsage")
	if len(ekus) == 0 {
		ekus = templateAttr(attrs, "msPKI-Certificate-Application-Policy")
	}
	hasEKU := func(oid string) bool {
		for _, e := range ekus {
			if strings.TrimSpace(e) == oid {
				return true
			}
		}
		return false
	}
	var authEKU string
	for oid, label := range authEKUs {
		if hasEKU(oid) {
			authEKU = label
			break
		}
	}
	// NO EKU AT ALL MEANS ANY PURPOSE. An empty pKIExtendedKeyUsage is not a
	// restriction — it is the absence of one, and a certificate issued from
	// such a template authenticates. Treating "no EKU" as "no auth EKU" would
	// hide the broadest templates there are.
	noEKUs := len(ekus) == 0
	if noEKUs {
		authEKU = "no EKU restriction at all (any purpose)"
	}

	// The two gates that stop an enrollee from getting what they asked for.
	managerApproval := enrollFlag&enrollPendAllRequests != 0
	needsSignatures := raSigs > 0

	enrollees := unprivilegedEnrollees(sd)
	known := len(sd.ACEs) > 0 || sd.DACLAbsent
	sort.Strings(enrollees)

	add := func(esc, why, sev string) {
		out = append(out, ESC{
			Name: esc, Object: name, Severity: sev, Why: why,
			Enrollees: enrollees, EnrolleesKnown: known,
		})
	}

	// Severity is the right, escalated by who holds it — the same rule the ACL
	// analysis uses. A template that nobody unprivileged can enroll in is a
	// note; the identical template with Domain Users on it is critical.
	sev := func(base string) string {
		if !known {
			// NOT "critical by default". The conditions are met and who can use
			// them is unknown; calling that critical would make every
			// unreadable template an emergency.
			return "high"
		}
		if len(enrollees) == 0 {
			return "note"
		}
		for _, e := range enrollees {
			for _, broad := range []string{"Everyone", "Authenticated Users", "Domain Users",
				"Domain Computers", "ANONYMOUS LOGON", "BUILTIN\\Users"} {
				if e == broad {
					return "critical"
				}
			}
		}
		return base
	}

	// ── ESC1 ───────────────────────────────────────────────────────────────
	// The enrollee names the subject, the certificate authenticates, and
	// nothing gates the request.
	if haveNameFlag && nameFlag&certNameEnrolleeSuppliesSubject != 0 && authEKU != "" {
		switch {
		case managerApproval:
			add("ESC1 (gated)", "the enrollee supplies the subject and the certificate "+
				"authenticates ("+authEKU+") — but every request needs manager "+
				"approval, so it is not self-service", "note")
		case needsSignatures:
			add("ESC1 (gated)", fmt.Sprintf("the enrollee supplies the subject and the "+
				"certificate authenticates (%s) — but %d authorized signature(s) are "+
				"required, so it is not self-service", authEKU, raSigs), "note")
		default:
			add("ESC1", "the enrollee SUPPLIES THE SUBJECT, the certificate "+
				"authenticates ("+authEKU+"), and there is no approval or signature "+
				"gate: request a certificate for any user, including a domain admin, "+
				"and authenticate as them", sev("high"))
		}
	}

	// ── ESC2 ───────────────────────────────────────────────────────────────
	// Any Purpose, or no EKU at all: the certificate can be used for anything,
	// which includes being a signing certificate for an ESC3 request.
	if hasEKU(ekuAnyPurpose) || noEKUs {
		if !managerApproval && !needsSignatures {
			add("ESC2", "the template has Any Purpose EKU or no EKU restriction at all, "+
				"so a certificate from it can be used for anything — including signing "+
				"a request on behalf of someone else", sev("high"))
		}
	}

	// ── ESC3 ───────────────────────────────────────────────────────────────
	// Certificate Request Agent: enroll on behalf of another principal.
	if hasEKU(ekuCertificateReqAgent) {
		add("ESC3", "the template grants the Certificate Request Agent EKU: a holder can "+
			"request certificates ON BEHALF OF other principals, which is the enrolment "+
			"agent role", sev("high"))
	}

	// ── ESC9 ───────────────────────────────────────────────────────────────
	// No security extension: the certificate carries no SID binding, so the
	// strong-mapping hardening does not apply to it.
	if enrollFlag&enrollNoSecurityExtension != 0 {
		add("ESC9", "NO_SECURITY_EXTENSION is set: the certificate carries no SID "+
			"binding, so a subject rewritten by any other means is not caught by "+
			"strong certificate mapping", sev("high"))
	}

	// ── ESC4 ───────────────────────────────────────────────────────────────
	// Write access to the template OBJECT: whoever has it can turn the template
	// into ESC1 themselves. It is a finding regardless of the template's
	// current configuration, which is exactly why it is separate.
	if len(sd.ACEs) > 0 {
		for _, d := range AnalyseDACL(name, sd) {
			switch d.Right {
			case "GenericAll", "WriteDacl", "WriteOwner", "GenericWrite":
				who := d.Name
				if who == "" {
					who = d.Trustee
				}
				out = append(out, ESC{
					Name: "ESC4", Object: name, Severity: d.Severity,
					Why: who + " holds " + d.Right + " over the template object: they can " +
						"rewrite it into ESC1 and then enroll. The template's CURRENT " +
						"configuration does not matter.",
					EnrolleesKnown: true,
				})
			}
		}
	}

	// Subject-alternative-name requirements are not a finding on their own, but
	// they change what an ESC1 certificate can claim, so they are reported
	// where ESC1 was found.
	if len(out) > 0 && haveNameFlag {
		var san []string
		if nameFlag&certNameSubjectAltRequireUPN != 0 {
			san = append(san, "UPN")
		}
		if nameFlag&certNameSubjectAltRequireSPN != 0 {
			san = append(san, "SPN")
		}
		if nameFlag&certNameSubjectAltRequireDNS != 0 {
			san = append(san, "DNS")
		}
		if nameFlag&certNameSubjectAltRequireDomain != 0 {
			san = append(san, "domain DNS")
		}
		if len(san) > 0 {
			out = append(out, ESC{
				Name: "note", Object: name, Severity: "note", EnrolleesKnown: known,
				Why: "the template requires " + strings.Join(san, ", ") + " in the " +
					"subject alternative name, which constrains what an issued " +
					"certificate can claim to be",
			})
		}
	}

	rank := map[string]int{"critical": 0, "high": 1, "note": 2}
	sort.SliceStable(out, func(i, j int) bool {
		return rank[out[i].Severity] < rank[out[j].Severity]
	})
	return out
}

// ClassifyCA reads the certification authority object itself.
//
// WHAT IT DELIBERATELY DOES NOT CLAIM — and the first version got this wrong
// against a real CA, which is why it is written out here.
//
// ESC7 is ManageCA / ManageCertificates. Those permissions do NOT live in the
// directory: they live in the CA's own registry (Certipy reads them over the
// remote-registry protocol, not LDAP). The pKIEnrollmentService object's DACL
// controls something else entirely — who may READ it and who may ENROLL at it.
//
// The first version triggered ESC7 on any CONTROL_ACCESS ACE, and measured
// against GOAD's SEVENKINGDOMS-CA that reported:
//
//	CRITICAL ESC7  Authenticated Users holds management rights over the CA
//
// Authenticated Users holds ENROLMENT, which every CA grants by design. That
// was a confident misclassification of the exact kind this file's own comment
// warns about, found by running it rather than by reading it.
//
// What the directory object genuinely shows is WRITE access to it — and that is
// still a real finding: whoever can write it can add a template to
// certificateTemplates and publish one.
func ClassifyCA(name string, attrs map[string][]string, sd SecurityDescriptor) []ESC {
	var out []ESC

	// Write access to the CA OBJECT. Not ESC7 — named for what it is.
	for _, ace := range sd.ACEs {
		if !ace.Allow || isExpectedPrivileged(ace.Trustee) {
			continue
		}
		if ace.Mask&(rightGenericAll|rightWriteDACL|rightWriteOwner|rightGenericWrite) == 0 {
			continue
		}
		who := ace.Name
		if who == "" {
			who = ace.Trustee
		}
		sev := "high"
		if isBroadTrustee(ace.Trustee) {
			sev = "critical"
		}
		out = append(out, ESC{
			Name: "CA object writable", Object: name, Severity: sev, EnrolleesKnown: true,
			Why: who + " can WRITE the certification authority object: they can add a " +
				"template to certificateTemplates and publish it, which is how an " +
				"unpublished vulnerable template becomes enrollable. This is NOT " +
				"ESC7 — ManageCA lives in the CA's registry, not in the directory.",
		})
	}

	// Who may enroll AT the CA. Every CA grants this to Authenticated Users by
	// design, so it is a note: it is context for the template findings, not a
	// finding of its own.
	if en := unprivilegedEnrollees(sd); len(en) > 0 {
		sort.Strings(en)
		out = append(out, ESC{
			Name: "note", Object: name, Severity: "note", EnrolleesKnown: true,
			Enrollees: en,
			Why: "may enroll at this CA: " + strings.Join(en, ", ") +
				". Every CA grants this broadly by design — it is what makes a " +
				"vulnerable TEMPLATE reachable, not a finding in itself.",
		})
	}

	if tpls := templateAttr(attrs, "certificateTemplates"); len(tpls) > 0 {
		out = append(out, ESC{
			Name: "note", Object: name, Severity: "note", EnrolleesKnown: true,
			Why: fmt.Sprintf("%d template(s) are published on this CA: %s", len(tpls),
				strings.Join(tpls, ", ")),
		})
	}

	rank := map[string]int{"critical": 0, "high": 1, "note": 2}
	sort.SliceStable(out, func(i, j int) bool {
		return rank[out[i].Severity] < rank[out[j].Severity]
	})
	return out
}

// ADCSHonesty states what this classification cannot see.
func ADCSHonesty() []string {
	return []string{
		"ESC6 AND ESC7 CANNOT BE SEEN OVER LDAP AT ALL. EDITF_ATTRIBUTESUBJECTALTNAME2 " +
			"and the ManageCA / ManageCertificates permissions both live in the CA's own " +
			"REGISTRY, which this tool does not read. A CA reported with nothing is a CA " +
			"whose two most serious misconfigurations were never examined.",
		"ESC6 CANNOT BE SEEN OVER LDAP. EDITF_ATTRIBUTESUBJECTALTNAME2 lives in the " +
			"CA's registry, not in the directory. If it is set, every template with an " +
			"authentication EKU behaves like ESC1 regardless of what is reported here — " +
			"so a clean result does not mean a safe CA.",
		"ESC8 IS NOT AN LDAP FINDING either: it is the web-enrolment endpoint accepting " +
			"relayed NTLM, which is a network condition and needs a different probe.",
		"Enrolment rights are read from the template's DACL. Where this bind could not " +
			"read it, the finding says so — \"the conditions are met, who can use them is " +
			"unknown\" is a different statement from \"nobody can use them\".",
		"Group membership is not resolved: a template enrollable by a group that is " +
			"empty is harmless and looks identical to one enrollable by everyone in it.",
		"A template that is PUBLISHED on no CA cannot be enrolled at all. This reads " +
			"templates from the Configuration partition; whether a CA offers them is the " +
			"CA object's certificateTemplates attribute.",
	}
}
