package adgraph

// CERTIFICATE TEMPLATES, CLASSIFIED FROM THEIR BITS.
//
// A flag value one bit off produces a CONFIDENT MISCLASSIFICATION: a template
// reported as ESC1 that is not sends an operator to request a certificate that
// will be refused, and — far worse — a template that IS ESC1 reported as clean
// means the shortest path to domain admin on many estates goes unmentioned.
//
// So the constants are pinned against the real values (verified against
// Certipy's constants.py while writing this, not recalled), and every rule is
// tested for the flag it means AND the neighbouring flag it must not claim.
//
// THE DIVISION THESE TESTS GUARD MOST CAREFULLY is between a template's
// CONFIGURATION and WHO MAY ENROLL IN IT. Those are two independent facts from
// two different places — the attributes and the DACL — and the DACL may not
// have come back. "The conditions are met and nobody unprivileged can enroll"
// and "the conditions are met and I could not read who can enroll" are
// opposite conclusions that produce an identical-looking row.

import (
	"strconv"
	"strings"
	"testing"
)

// THE FLAG VALUES BELOW ARE LITERALS, NOT THE PACKAGE'S OWN CONSTANTS.
//
// The first version of these tests built every fixture from
// certNameEnrolleeSuppliesSubject and friends — the same constants the code
// checks. A falsification that shifted the constant by one bit shifted the
// FIXTURE and the CHECK together, so they still agreed and the test passed. The
// test could not detect a wrong constant value at all, which was the single
// thing it most needed to detect.
//
// These are the real values from the protocol, written out here independently:
//
//	msPKI-Certificate-Name-Flag
//	  0x00000001  CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT
//	  0x02000000  CT_FLAG_SUBJECT_ALT_REQUIRE_UPN
//	msPKI-Enrollment-Flag
//	  0x00000002  CT_FLAG_PEND_ALL_REQUESTS      (manager approval)
//	  0x00080000  CT_FLAG_NO_SECURITY_EXTENSION  (ESC9)
const (
	rawEnrolleeSuppliesSubject = 0x00000001
	rawSubjectAltRequireUPN    = 0x02000000
	rawPendAllRequests         = 0x00000002
	rawNoSecurityExtension     = 0x00080000
)

// AND THE CONSTANTS THE CODE USES MUST EQUAL THEM. This is the assertion the
// fixtures could not make.
func TestTheTemplateFlagConstantsAreTheProtocolsOwnValues(t *testing.T) {
	cases := []struct {
		name string
		got  int
		want int
	}{
		{"CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT", certNameEnrolleeSuppliesSubject, rawEnrolleeSuppliesSubject},
		{"CT_FLAG_SUBJECT_ALT_REQUIRE_UPN", certNameSubjectAltRequireUPN, rawSubjectAltRequireUPN},
		{"CT_FLAG_PEND_ALL_REQUESTS", enrollPendAllRequests, rawPendAllRequests},
		{"CT_FLAG_NO_SECURITY_EXTENSION", enrollNoSecurityExtension, rawNoSecurityExtension},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s is %#x in this package, %#x in the protocol — a flag one bit "+
				"off produces a confident misclassification", c.name, c.got, c.want)
		}
	}
	// The EKU OIDs too: a wrong digit makes a template silently fall out of
	// every classification.
	for name, want := range map[string]string{
		"Client Authentication":        "1.3.6.1.5.5.7.3.2",
		"Smart Card Logon":             "1.3.6.1.4.1.311.20.2.2",
		"PKINIT Client Authentication": "1.3.6.1.5.2.3.4",
		"Certificate Request Agent":    "1.3.6.1.4.1.311.20.2.1",
		"Any Purpose":                  "2.5.29.37.0",
	} {
		if _, ok := authEKUs[want]; !ok {
			t.Errorf("%s (%s) is not in the authenticating-EKU set", name, want)
		}
	}
	// And a code-signing EKU must NOT be in it.
	if _, ok := authEKUs["1.3.6.1.5.5.7.3.3"]; ok {
		t.Error("code signing is treated as an authenticating EKU")
	}
}

// tmpl builds a template's attribute map the way LDAP returns it: every value a
// string, every number decimal.
func tmpl(nameFlag, enrollFlag, raSigs int64, ekus ...string) map[string][]string {
	m := map[string][]string{
		"cn":                          {"TestTemplate"},
		"msPKI-Certificate-Name-Flag": {strconv.FormatInt(nameFlag, 10)},
		"msPKI-Enrollment-Flag":       {strconv.FormatInt(enrollFlag, 10)},
		"msPKI-RA-Signature":          {strconv.FormatInt(raSigs, 10)},
	}
	if len(ekus) > 0 {
		m["pKIExtendedKeyUsage"] = ekus
	}
	return m
}

// enrollableBy builds a template DACL granting the Certificate-Enrollment
// extended right to one trustee.
func enrollableBy(sid []byte) SecurityDescriptor {
	sd, err := ParseSecurityDescriptor(descriptor(domainSID(512),
		ace(0x00, 0x00, rightGenericAll, sidBytes(1, 5, 18)), // SYSTEM, omitted
		objectACE(0x05, 0x00, rightControlAccess,
			"0e10c968-78fb-11d2-90d4-00c04f79dc55", sid),
	))
	if err != nil {
		panic(err)
	}
	return sd
}

func escNames(fs []ESC) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Name)
	}
	return out
}

func hasESC(fs []ESC, name string) *ESC {
	for i := range fs {
		if fs[i].Name == name {
			return &fs[i]
		}
	}
	return nil
}

// ESC1 NEEDS THREE THINGS AT ONCE: an enrollee-supplied subject, an EKU that
// authenticates, and no gate. Reporting it on two of the three is the
// misclassification that wastes an operator's time; missing it when all three
// hold is the one that loses the engagement.
func TestESC1NeedsSubjectAndAuthEKUAndNoGate(t *testing.T) {
	broad := sidBytes(1, 5, 11) // Authenticated Users

	// All three: the real thing.
	fs := ClassifyTemplate("VulnTemplate",
		tmpl(rawEnrolleeSuppliesSubject, 0, 0, ekuClientAuth),
		enrollableBy(broad))
	e := hasESC(fs, "ESC1")
	if e == nil {
		t.Fatalf("the textbook ESC1 template was not classified: %v", escNames(fs))
	}
	if e.Severity != "critical" {
		t.Errorf("ESC1 enrollable by Authenticated Users is %q", e.Severity)
	}
	if !e.EnrolleesKnown || len(e.Enrollees) == 0 {
		t.Errorf("the enrollees were not reported: known=%v %v", e.EnrolleesKnown, e.Enrollees)
	}

	// No enrollee-supplied subject: the certificate is for whoever the CA says.
	fs = ClassifyTemplate("T", tmpl(0, 0, 0, ekuClientAuth), enrollableBy(broad))
	if hasESC(fs, "ESC1") != nil {
		t.Error("a template that does NOT let the enrollee supply the subject was " +
			"classified ESC1")
	}

	// An authenticating EKU is required: a code-signing template with a
	// supplied subject is not an impersonation primitive.
	fs = ClassifyTemplate("T",
		tmpl(rawEnrolleeSuppliesSubject, 0, 0, "1.3.6.1.5.5.7.3.3"),
		enrollableBy(broad))
	if hasESC(fs, "ESC1") != nil {
		t.Error("a template whose only EKU is code signing was classified ESC1")
	}

	// THE GATES. Both of these make the template not self-service, and both
	// have to be reported as gated rather than dropped — an approval process
	// that someone can social-engineer is still worth seeing.
	for _, c := range []struct {
		name       string
		enrollFlag int64
		raSigs     int64
		wantWhy    string
	}{
		{"manager approval", rawPendAllRequests, 0, "manager approval"},
		{"authorized signatures", 0, 1, "authorized signature"},
	} {
		fs = ClassifyTemplate("T",
			tmpl(rawEnrolleeSuppliesSubject, c.enrollFlag, c.raSigs, ekuClientAuth),
			enrollableBy(broad))
		if hasESC(fs, "ESC1") != nil {
			t.Errorf("%s did not stop the ESC1 classification", c.name)
		}
		g := hasESC(fs, "ESC1 (gated)")
		if g == nil {
			t.Errorf("%s made the template vanish instead of marking it gated: %v",
				c.name, escNames(fs))
			continue
		}
		if !strings.Contains(g.Why, c.wantWhy) {
			t.Errorf("%s: the reason does not name the gate: %q", c.name, g.Why)
		}
		if g.Severity != "note" {
			t.Errorf("%s: a gated template is %q", c.name, g.Severity)
		}
	}
}

// EVERY AUTHENTICATING EKU COUNTS, not just Client Authentication. Smart Card
// Logon and PKINIT Client Authentication are the ones most often forgotten, and
// a template with only those is exactly as exploitable.
func TestEveryAuthenticatingEKUMakesESC1Possible(t *testing.T) {
	broad := sidBytes(1, 5, 11)
	for _, oid := range []string{
		ekuClientAuth, ekuSmartCardLogon, ekuPKINITClientAuth, ekuAnyPurpose,
	} {
		fs := ClassifyTemplate("T",
			tmpl(rawEnrolleeSuppliesSubject, 0, 0, oid),
			enrollableBy(broad))
		if hasESC(fs, "ESC1") == nil {
			t.Errorf("EKU %s did not produce ESC1: %v", oid, escNames(fs))
		}
	}
}

// NO EKU AT ALL IS NOT A RESTRICTION — it is the absence of one, and a
// certificate from such a template authenticates. Treating an empty
// pKIExtendedKeyUsage as "no auth EKU" hides the broadest templates there are.
func TestATemplateWithNoEKUIsTreatedAsAnyPurpose(t *testing.T) {
	broad := sidBytes(1, 5, 11)
	fs := ClassifyTemplate("NoEKU",
		tmpl(rawEnrolleeSuppliesSubject, 0, 0), // no EKU values at all
		enrollableBy(broad))
	if hasESC(fs, "ESC1") == nil {
		t.Errorf("a template with no EKU restriction was not classified ESC1: %v",
			escNames(fs))
	}
	if hasESC(fs, "ESC2") == nil {
		t.Errorf("a template with no EKU restriction was not classified ESC2: %v",
			escNames(fs))
	}
	e := hasESC(fs, "ESC1")
	if !strings.Contains(e.Why, "no EKU restriction") {
		t.Errorf("the reason does not say the template has no EKU at all: %q", e.Why)
	}
}

func TestESC2AndESC3AreRecognisedByTheirEKUs(t *testing.T) {
	broad := sidBytes(1, 5, 11)

	// ESC2: Any Purpose.
	fs := ClassifyTemplate("AnyPurpose", tmpl(0, 0, 0, ekuAnyPurpose), enrollableBy(broad))
	if hasESC(fs, "ESC2") == nil {
		t.Errorf("Any Purpose was not classified ESC2: %v", escNames(fs))
	}
	// And a gate stops it, because an approval queue is a gate on ESC2 too.
	fs = ClassifyTemplate("AnyPurpose",
		tmpl(0, rawPendAllRequests, 0, ekuAnyPurpose), enrollableBy(broad))
	if hasESC(fs, "ESC2") != nil {
		t.Error("manager approval did not stop the ESC2 classification")
	}

	// ESC3: the enrolment agent.
	fs = ClassifyTemplate("Agent", tmpl(0, 0, 0, ekuCertificateReqAgent), enrollableBy(broad))
	e := hasESC(fs, "ESC3")
	if e == nil {
		t.Fatalf("Certificate Request Agent was not classified ESC3: %v", escNames(fs))
	}
	if !strings.Contains(e.Why, "ON BEHALF OF") {
		t.Errorf("ESC3 does not explain what the agent EKU does: %q", e.Why)
	}
	// Client Authentication alone is NOT ESC3.
	fs = ClassifyTemplate("Plain", tmpl(0, 0, 0, ekuClientAuth), enrollableBy(broad))
	if hasESC(fs, "ESC3") != nil {
		t.Error("a plain client-auth template was classified ESC3")
	}
}

// ESC9 is its own bit and must not be confused with the enrolment gates that
// live in the same attribute.
func TestESC9IsTheNoSecurityExtensionBitAndNothingElse(t *testing.T) {
	broad := sidBytes(1, 5, 11)
	fs := ClassifyTemplate("NoSecExt",
		tmpl(0, rawNoSecurityExtension, 0, ekuClientAuth), enrollableBy(broad))
	e := hasESC(fs, "ESC9")
	if e == nil {
		t.Fatalf("NO_SECURITY_EXTENSION was not classified ESC9: %v", escNames(fs))
	}
	if !strings.Contains(e.Why, "SID") {
		t.Errorf("ESC9 does not explain what is missing: %q", e.Why)
	}
	// The neighbouring bit in the same attribute must not produce it.
	fs = ClassifyTemplate("Pending",
		tmpl(0, rawPendAllRequests, 0, ekuClientAuth), enrollableBy(broad))
	if hasESC(fs, "ESC9") != nil {
		t.Error("PEND_ALL_REQUESTS was misread as NO_SECURITY_EXTENSION")
	}
}

// ESC4 IS A FINDING WHATEVER THE TEMPLATE CURRENTLY SAYS. Whoever can rewrite
// the template can make it ESC1 themselves, so a "clean" configuration is
// irrelevant — and that is exactly why it is classified separately rather than
// folded into ESC1.
func TestESC4IsWriteAccessToTheTemplateRegardlessOfItsConfiguration(t *testing.T) {
	// A deliberately harmless template: no supplied subject, no auth EKU.
	sd, err := ParseSecurityDescriptor(descriptor(domainSID(512),
		ace(0x00, 0x00, rightGenericAll, sidBytes(1, 5, 18)), // SYSTEM, omitted
		ace(0x00, 0x00, rightWriteDACL, domainSID(1337)),     // one account
	))
	if err != nil {
		t.Fatal(err)
	}
	fs := ClassifyTemplate("Harmless", tmpl(0, 0, 0, "1.3.6.1.5.5.7.3.3"), sd)
	e := hasESC(fs, "ESC4")
	if e == nil {
		t.Fatalf("write access to a harmless template was not classified ESC4: %v",
			escNames(fs))
	}
	if !strings.Contains(e.Why, "CURRENT configuration does not matter") {
		t.Errorf("ESC4 does not say that the template's current state is irrelevant: %q",
			e.Why)
	}
	// And the by-design holders are not reported, or every template in the
	// forest is ESC4.
	for _, f := range fs {
		if f.Name == "ESC4" && strings.Contains(f.Why, "SYSTEM") {
			t.Error("SYSTEM holding full control was reported as ESC4")
		}
	}
}

// THE DIVISION THAT MATTERS MOST. "Nobody unprivileged can enroll" and "I could
// not read who can enroll" are opposite conclusions from an identical-looking
// row, and only EnrolleesKnown separates them.
func TestAnUnreadableDACLIsNotAnEmptyOne(t *testing.T) {
	cfg := tmpl(rawEnrolleeSuppliesSubject, 0, 0, ekuClientAuth)

	// No descriptor came back at all.
	fs := ClassifyTemplate("Unknown", cfg, SecurityDescriptor{})
	e := hasESC(fs, "ESC1")
	if e == nil {
		t.Fatal("a template whose DACL could not be read produced no configuration " +
			"finding; the attributes alone are enough to say the conditions are met")
	}
	if e.EnrolleesKnown {
		t.Error("an absent descriptor was reported as known enrolment rights")
	}
	if e.Severity != "high" {
		t.Errorf("an unreadable ESC1 template is %q; critical would make every "+
			"unreadable template an emergency, and note would hide it", e.Severity)
	}

	// A descriptor that was read and grants nothing unprivileged: a note.
	onlyAdmins, err := ParseSecurityDescriptor(descriptor(domainSID(512),
		objectACE(0x05, 0x00, rightControlAccess,
			"0e10c968-78fb-11d2-90d4-00c04f79dc55", domainSID(512)), // Domain Admins
	))
	if err != nil {
		t.Fatal(err)
	}
	fs = ClassifyTemplate("AdminsOnly", cfg, onlyAdmins)
	e = hasESC(fs, "ESC1")
	if e == nil {
		t.Fatal("an admins-only ESC1 template vanished")
	}
	if !e.EnrolleesKnown {
		t.Error("a descriptor that WAS read was reported as unknown")
	}
	if e.Severity != "note" {
		t.Errorf("a template only Domain Admins can enroll in is %q; every template "+
			"in every forest grants them, so that is not a finding", e.Severity)
	}
	if len(e.Enrollees) != 0 {
		t.Errorf("Domain Admins were listed as an enrollee of interest: %v", e.Enrollees)
	}
}

// Enrolment is an EXTENDED right, and the broadest grants do not name the
// enrolment GUID at all: CONTROL_ACCESS with no GUID grants every extended
// right, and GenericAll grants everything. Looking only for the named GUIDs
// misses exactly the worst cases.
func TestBlanketGrantsCountAsEnrolmentRights(t *testing.T) {
	cfg := tmpl(rawEnrolleeSuppliesSubject, 0, 0, ekuClientAuth)
	broad := sidBytes(1, 5, 11)

	for _, c := range []struct {
		name string
		sd   SecurityDescriptor
	}{
		{"all extended rights", func() SecurityDescriptor {
			sd, _ := ParseSecurityDescriptor(descriptor(domainSID(512),
				ace(0x00, 0x00, rightControlAccess, broad)))
			return sd
		}()},
		{"GenericAll", func() SecurityDescriptor {
			sd, _ := ParseSecurityDescriptor(descriptor(domainSID(512),
				ace(0x00, 0x00, rightGenericAll, broad)))
			return sd
		}()},
		{"auto-enrollment", func() SecurityDescriptor {
			sd, _ := ParseSecurityDescriptor(descriptor(domainSID(512),
				objectACE(0x05, 0x00, rightControlAccess,
					"a05b8cc2-17bc-4802-a710-e7c15ab866a2", broad)))
			return sd
		}()},
	} {
		fs := ClassifyTemplate("T", cfg, c.sd)
		e := hasESC(fs, "ESC1")
		if e == nil {
			t.Errorf("%s: ESC1 was not reported at all", c.name)
			continue
		}
		if e.Severity != "critical" {
			t.Errorf("%s granted to Authenticated Users is %q, not critical",
				c.name, e.Severity)
		}
	}

	// A plain property write is NOT an enrolment right.
	sd, _ := ParseSecurityDescriptor(descriptor(domainSID(512),
		ace(0x00, 0x00, rightWriteProp, broad)))
	fs := ClassifyTemplate("T", cfg, sd)
	if e := hasESC(fs, "ESC1"); e != nil && len(e.Enrollees) > 0 {
		t.Errorf("a WriteProperty ACE was counted as an enrolment right: %v", e.Enrollees)
	}
}

// AN ENROLMENT ACE ON A CA IS NOT ESC7.
//
// This test exists because the first version claimed it was. Measured against
// GOAD's SEVENKINGDOMS-CA, it reported:
//
//	CRITICAL ESC7  Authenticated Users holds management rights over the CA
//
// Authenticated Users holds ENROLMENT, which every CA in every forest grants by
// design. ManageCA and ManageCertificates do not live in the directory at all —
// they live in the CA's registry, which is why Certipy reads them over the
// remote-registry protocol rather than over LDAP.
//
// A confident misclassification on the most important object in an AD CS
// estate, found by running it against a real one rather than by reading it.
func TestAnEnrolmentACEOnACAIsNotAManagementFinding(t *testing.T) {
	// Exactly GOAD's shape: Authenticated Users with the enrolment extended
	// right, nothing else.
	sd, err := ParseSecurityDescriptor(descriptor(domainSID(512),
		ace(0x00, 0x00, rightGenericAll, sidBytes(1, 5, 18)), // SYSTEM, omitted
		objectACE(0x05, 0x00, rightControlAccess,
			"0e10c968-78fb-11d2-90d4-00c04f79dc55", sidBytes(1, 5, 11)),
	))
	if err != nil {
		t.Fatal(err)
	}
	fs := ClassifyCA("SEVENKINGDOMS-CA", map[string][]string{
		"cn":                   {"SEVENKINGDOMS-CA"},
		"certificateTemplates": {"User", "Machine"},
	}, sd)

	if e := hasESC(fs, "ESC7"); e != nil {
		t.Errorf("an enrolment ACE was reported as ESC7: %q", e.Why)
	}
	for _, f := range fs {
		if f.Severity == "critical" {
			t.Errorf("enrolment rights that every CA grants produced a CRITICAL "+
				"finding: %s — %q", f.Name, f.Why)
		}
	}
	// It is still REPORTED, as context: a vulnerable template is only reachable
	// because somebody can enroll at the CA.
	var sawEnrol bool
	for _, f := range fs {
		if strings.Contains(f.Why, "may enroll at this CA") {
			sawEnrol = true
			if f.Severity != "note" {
				t.Errorf("enrolment at the CA is %q", f.Severity)
			}
		}
	}
	if !sawEnrol {
		t.Error("who may enroll at the CA is not reported at all; it is the context " +
			"that makes a template finding reachable")
	}
}

// WRITE ACCESS TO THE CA OBJECT IS A REAL FINDING, and it is named for what it
// is rather than borrowing ESC7's name: whoever can write it can publish a
// template that was not published before.
func TestWriteAccessToTheCAObjectIsReportedAndNotCalledESC7(t *testing.T) {
	sd, err := ParseSecurityDescriptor(descriptor(domainSID(512),
		ace(0x00, 0x00, rightGenericAll, sidBytes(1, 5, 18)), // SYSTEM, omitted
		ace(0x00, 0x00, rightWriteDACL, domainSID(513)),      // Domain Users
	))
	if err != nil {
		t.Fatal(err)
	}
	fs := ClassifyCA("SEVENKINGDOMS-CA", map[string][]string{
		"cn": {"SEVENKINGDOMS-CA"},
	}, sd)
	e := hasESC(fs, "CA object writable")
	if e == nil {
		t.Fatalf("write access to the CA object was not reported: %v", escNames(fs))
	}
	if e.Severity != "critical" {
		t.Errorf("Domain Users able to write the CA object is %q", e.Severity)
	}
	if !strings.Contains(e.Why, "certificateTemplates") {
		t.Errorf("the finding does not say what writing the CA achieves: %q", e.Why)
	}
	// And it says explicitly that it is NOT ESC7, because a reader who knows
	// the ESC numbering will assume it is.
	if !strings.Contains(e.Why, "NOT ESC7") {
		t.Errorf("the finding does not distinguish itself from ESC7: %q", e.Why)
	}
	// SYSTEM is omitted, or every CA in every forest is a finding.
	for _, f := range fs {
		if strings.Contains(f.Why, "SYSTEM") {
			t.Error("SYSTEM was reported")
		}
	}
	// The published template list is reported, because a template nobody
	// publishes cannot be enrolled at all.
	fs = ClassifyCA("CA", map[string][]string{
		"certificateTemplates": {"User", "Machine", "VulnTemplate"},
	}, SecurityDescriptor{})
	var sawTemplates bool
	for _, f := range fs {
		if strings.Contains(f.Why, "template(s) are published") {
			sawTemplates = true
		}
	}
	if !sawTemplates {
		t.Error("the CA's published template list is not reported, so a template " +
			"that cannot be enrolled looks the same as one that can")
	}
}

// THE LIMITS TRAVEL WITH THE ANSWER. ESC6 and ESC8 are not LDAP findings at
// all, and a clean result that does not say so would be read as a clean CA.
func TestTheADCSAnalysisStatesWhatItCannotSee(t *testing.T) {
	h := strings.Join(ADCSHonesty(), " ")
	for _, want := range []string{
		"EDITF_ATTRIBUTESUBJECTALTNAME2", // ESC6, registry-only
		"ManageCA",                       // ESC7, also registry-only
		"ESC8",                           // web enrolment + relay
		"REGISTRY",
		"certificateTemplates", // a template nobody publishes
	} {
		if !strings.Contains(h, want) {
			t.Errorf("the honesty block does not mention %q: %v", want, ADCSHonesty())
		}
	}
	// And it must say that a clean result is not a safe CA, because that is the
	// conclusion a reader will otherwise draw.
	if !strings.Contains(h, "clean result does not mean a safe CA") {
		t.Error("the honesty block does not warn that a clean ESC6 result is not a " +
			"clean CA — ESC6 is invisible here and would make every template ESC1")
	}
}
