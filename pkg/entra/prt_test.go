package entra

// THE PRT COOKIE IS CRYPTOGRAPHY, SO IT IS EITHER RIGHT OR IT IS USELESS.
//
// A cookie with a key derived over the wrong bytes does not fail loudly: it is a
// well-formed JWT that Entra rejects with a generic error, and the operator
// spends the afternoon suspecting the PRT, the nonce, the clock and the tenant.
// So these tests pin the derivation byte for byte.
//
// WHAT THEY DO NOT PROVE, stated here rather than implied:
//
//	THERE IS NO CROSS-CHECK AGAINST ROADtools' OUTPUT. Confirming that would
//	need roadlib and a real PRT, and neither is in this repository. What is
//	checked is that the derivation follows SP800-108 counter mode with the
//	layout Entra uses, computed independently in the test from the primitives,
//	and that the one subtle invariant holds — the key is derived over exactly
//	the payload bytes that get signed. A transcription error in the label or
//	the length field would survive all of this, and only a real tenant would
//	show it.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// THE KDF IS SP800-108 COUNTER MODE, COMPUTED INDEPENDENTLY HERE.
//
// The test builds `fixed` from the primitives rather than calling the function
// it is testing, so a change to either side is a disagreement rather than a
// matching pair of mistakes.
func TestTheSessionKeyDerivationFollowsSP800108CounterMode(t *testing.T) {
	sessionKey := []byte("0123456789abcdef0123456789abcdef") // 32 bytes
	context := []byte("------context-24-bytes--")

	got, err := DeriveSessionKey(sessionKey, context)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 32 {
		t.Fatalf("derived %d bytes, want 32", len(got))
	}

	// Independently: fixed = label || 0x00 || context || uint32be(bits)
	var fixed []byte
	fixed = append(fixed, []byte("AzureAD-SecureConversation")...)
	fixed = append(fixed, 0x00)
	fixed = append(fixed, context...)
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], 256)
	fixed = append(fixed, l[:]...)
	var ctr [4]byte
	binary.BigEndian.PutUint32(ctr[:], 1)
	m := hmac.New(sha256.New, sessionKey)
	m.Write(ctr[:])
	m.Write(fixed)
	want := m.Sum(nil)

	if !hmac.Equal(got, want) {
		t.Errorf("the derivation disagrees with an independent SP800-108 counter-mode "+
			"computation:\n got  %x\n want %x", got, want)
	}

	// THE LENGTH FIELD IS IN BITS. A byte count there is the classic
	// transcription error and produces a key that is wrong in a way nothing
	// local can detect.
	var bytesNotBits []byte
	bytesNotBits = append(bytesNotBits, []byte("AzureAD-SecureConversation")...)
	bytesNotBits = append(bytesNotBits, 0x00)
	bytesNotBits = append(bytesNotBits, context...)
	binary.BigEndian.PutUint32(l[:], 32)
	bytesNotBits = append(bytesNotBits, l[:]...)
	m2 := hmac.New(sha256.New, sessionKey)
	m2.Write(ctr[:])
	m2.Write(bytesNotBits)
	if hmac.Equal(got, m2.Sum(nil)) {
		t.Error("the length field is a byte count, not a bit count")
	}

	// AND IT IS KEYED BY THE SESSION KEY, not by the context.
	other, _ := DeriveSessionKey([]byte("ffffffffffffffffffffffffffffffff"), context)
	if hmac.Equal(got, other) {
		t.Error("two different session keys derive the same key, so the session key " +
			"is not the HMAC key")
	}

	// A missing session key is refused with a reason, because the most common
	// way this fails is having the PRT and not the key.
	if _, err := DeriveSessionKey(nil, context); err == nil {
		t.Error("an empty session key was accepted")
	} else if !strings.Contains(err.Error(), "not usable") {
		t.Errorf("the refusal does not say why a PRT alone is not enough: %v", err)
	}
}

// THE SIGNING KEY IS DERIVED OVER EXACTLY THE PAYLOAD BYTES THAT ARE SIGNED.
//
// This is the one subtle invariant in the whole package. KDF v2 mixes
// SHA-256(payload) into the KDF context, so if the implementation hashed a
// RE-SERIALISED payload — different key order, different spacing — the key would
// be derived over bytes that are not the bytes in the cookie. The cookie would
// be well-formed and rejected, and the error would point at the session key.
func TestTheKeyIsDerivedOverTheSameBytesThatAreSigned(t *testing.T) {
	ctx := []byte("fixed-context-24-bytes!!")
	cookie, err := ForgePRTCookie(CookieOptions{
		PRT:        "0.AXoA-prt-value",
		SessionKey: []byte("0123456789abcdef0123456789abcdef"),
		Nonce:      "AwABAAAAnonce",
		Context:    ctx,
	})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(cookie, ".")
	if len(parts) != 3 {
		t.Fatalf("the cookie has %d segments, want 3", len(parts))
	}

	bodyBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("the payload segment is not base64url: %v", err)
	}

	// Recompute the signature using the payload bytes AS THEY APPEAR in the
	// cookie. If the implementation hashed something else, this disagrees.
	sum := sha256.Sum256(bodyBytes)
	derived, err := DeriveSessionKey([]byte("0123456789abcdef0123456789abcdef"),
		append(append([]byte{}, ctx...), sum[:]...))
	if err != nil {
		t.Fatal(err)
	}
	m := hmac.New(sha256.New, derived)
	m.Write([]byte(parts[0] + "." + parts[1]))
	want := base64.RawURLEncoding.EncodeToString(m.Sum(nil))

	if parts[2] != want {
		t.Errorf("the signature does not verify against a key derived from the "+
			"payload bytes in the cookie. The key was derived over different bytes "+
			"than the ones signed — a cookie that is well-formed and that Entra "+
			"rejects for a reason no local error reports.\n got  %s\n want %s",
			parts[2], want)
	}

	// AND THE HASH IS LOAD-BEARING: a cookie signed with a key derived WITHOUT
	// the payload hash (that is, KDF v1) must not verify, or v2 is not being
	// implemented at all.
	v1, err := DeriveSessionKey([]byte("0123456789abcdef0123456789abcdef"), ctx)
	if err != nil {
		t.Fatal(err)
	}
	m2 := hmac.New(sha256.New, v1)
	m2.Write([]byte(parts[0] + "." + parts[1]))
	if base64.RawURLEncoding.EncodeToString(m2.Sum(nil)) == parts[2] {
		t.Error("the signature verifies with a v1-derived key, so the payload hash " +
			"is not in the KDF context and kdf_ver: 2 in the header is a lie")
	}
}

// THE HEADER AND PAYLOAD CARRY WHAT THE SERVICE READS.
func TestTheCookieCarriesTheFieldsEntraReads(t *testing.T) {
	ctx := []byte("fixed-context-24-bytes!!")
	cookie, err := ForgePRTCookie(CookieOptions{
		PRT:        "0.AXoA-prt",
		SessionKey: []byte("0123456789abcdef0123456789abcdef"),
		Nonce:      "NONCE123",
		Context:    ctx,
	})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(cookie, ".")

	var head map[string]any
	hb, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if err := json.Unmarshal(hb, &head); err != nil {
		t.Fatalf("the header is not JSON: %v", err)
	}
	if head["alg"] != "HS256" {
		t.Errorf("alg is %v, want HS256", head["alg"])
	}
	if v, _ := head["kdf_ver"].(float64); v != 2 {
		t.Errorf("kdf_ver is %v, want 2", head["kdf_ver"])
	}
	// ctx is STANDARD base64, not base64url: it is a JSON string value, and
	// ROADtools emits it with the padded alphabet.
	gotCtx, err := base64.StdEncoding.DecodeString(head["ctx"].(string))
	if err != nil {
		t.Fatalf("ctx is not standard base64: %v", err)
	}
	if string(gotCtx) != string(ctx) {
		t.Errorf("the header's ctx is not the KDF context: %q vs %q", gotCtx, ctx)
	}

	var body map[string]string
	bb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if err := json.Unmarshal(bb, &body); err != nil {
		t.Fatalf("the payload is not JSON: %v", err)
	}
	if body["refresh_token"] != "0.AXoA-prt" {
		t.Errorf("refresh_token is %q", body["refresh_token"])
	}
	if body["is_primary"] != "true" {
		t.Errorf("is_primary is %q, want the STRING \"true\" — Entra reads a string "+
			"here and a JSON boolean is rejected", body["is_primary"])
	}
	if body["request_nonce"] != "NONCE123" {
		t.Errorf("request_nonce is %q", body["request_nonce"])
	}

	// WITHOUT A NONCE THE FIELD IS ABSENT, not empty: an empty request_nonce is
	// a different thing to the service than no request_nonce.
	noNonce, err := ForgePRTCookie(CookieOptions{
		PRT: "x", SessionKey: []byte("0123456789abcdef0123456789abcdef"), Context: ctx,
	})
	if err != nil {
		t.Fatal(err)
	}
	bb2, _ := base64.RawURLEncoding.DecodeString(strings.Split(noNonce, ".")[1])
	if strings.Contains(string(bb2), "request_nonce") {
		t.Errorf("a cookie built without a nonce still carries the field: %s", bb2)
	}
}

// THE CONTEXT IS RANDOM BY DEFAULT, so two cookies for the same PRT differ.
// A fixed context would make every cookie identical and trivially correlatable.
func TestTwoCookiesForTheSamePRTDiffer(t *testing.T) {
	opt := CookieOptions{
		PRT: "same-prt", SessionKey: []byte("0123456789abcdef0123456789abcdef"),
	}
	a, err := ForgePRTCookie(opt)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ForgePRTCookie(opt)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Error("two cookies for the same PRT are identical, so the KDF context is " +
			"not random — every replay would carry the same assertion")
	}
}

// THE REFUSALS SAY WHAT WENT WRONG, because both failures look identical from
// the outside.
func TestTheRefusalsNameTheActualProblem(t *testing.T) {
	if _, err := ForgePRTCookie(CookieOptions{
		SessionKey: []byte("0123456789abcdef0123456789abcdef"),
	}); err == nil {
		t.Error("a cookie was built with no PRT")
	} else if !strings.Contains(err.Error(), "cannot be computed here") {
		t.Errorf("the refusal does not say a PRT must be obtained, not computed: %v", err)
	}

	// A 32-byte key is required, and the usual mistake is capturing the
	// ENCRYPTED session key blob, which is longer.
	if _, err := ForgePRTCookie(CookieOptions{
		PRT: "x", SessionKey: make([]byte, 256),
	}); err == nil {
		t.Error("a 256-byte session key was accepted")
	} else if !strings.Contains(err.Error(), "encrypted blob") {
		t.Errorf("the refusal does not name the likely cause: %v", err)
	}
}

// ── claims and Conditional Access ─────────────────────────────────────────

func makeToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	body, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	head, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	return base64.RawURLEncoding.EncodeToString(head) + "." +
		base64.RawURLEncoding.EncodeToString(body) + ".signature-not-checked"
}

// THE CLAIMS ARE READ WITHOUT VERIFYING, AND THE NAME SAYS SO.
func TestTokenClaimsAreReadWithoutPretendingToVerify(t *testing.T) {
	tok := makeToken(t, map[string]any{
		"aud": "https://graph.microsoft.com", "tid": "contoso-tenant-id",
		"upn": "jon.snow@contoso.test", "deviceid": "dev-1234",
		"amr": []string{"pwd", "mfa"}, "exp": time.Now().Add(time.Hour).Unix(),
	})
	c, err := ParseToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	if c.UPN != "jon.snow@contoso.test" || c.DeviceID != "dev-1234" {
		t.Errorf("the claims were not read: %+v", c)
	}
	if !c.HasMFA() {
		t.Error("amr [pwd mfa] does not report a second factor")
	}
	if exp, _ := c.Expired(time.Now()); exp {
		t.Error("a token valid for an hour is reported expired")
	}
	if exp, ago := c.Expired(time.Now().Add(2 * time.Hour)); !exp || ago <= 0 {
		t.Errorf("an hour-old expiry is not reported: %v, %v", exp, ago)
	}

	// A PRT is NOT a JWT, and saying so is more useful than a parse error.
	if _, err := ParseToken("0.AXoAopaque-refresh-token"); err == nil {
		t.Error("an opaque PRT parsed as a JWT")
	} else if !strings.Contains(err.Error(), "OPAQUE refresh token") {
		t.Errorf("the error does not explain that a PRT has no claims: %v", err)
	}
}

// THE MFA GRANT IS THE ONE A PRT DOES NOT BYPASS.
//
// This is the claim that gets operators caught, so it is the assertion this
// package exists for.
func TestTheMFAGrantIsNotSatisfiedWithoutAnMFAClaim(t *testing.T) {
	noMFA, _ := ParseToken(makeToken(t, map[string]any{"amr": []string{"pwd"}}))
	a := AssessConditionalAccess(noMFA, DeviceState{Registered: true, Compliant: true})

	var mfa *Verdict
	for i := range a.Verdicts {
		if a.Verdicts[i].Grant == GrantMFA {
			mfa = &a.Verdicts[i]
		}
	}
	if mfa == nil {
		t.Fatal("the MFA grant is not assessed at all")
	}
	if mfa.Satisfied {
		t.Error("a token whose amr is [pwd] is reported as satisfying the MFA grant")
	}
	if !strings.Contains(mfa.Why, "does NOT bypass") {
		t.Errorf("the reason does not say this is the grant a PRT cannot bypass: %q",
			mfa.Why)
	}
	if !strings.Contains(mfa.Why, "no local computation") {
		t.Errorf("the reason does not say the claim cannot be added locally: %q",
			mfa.Why)
	}

	// With an MFA claim it IS satisfied — and the reason names where the claim
	// has to have come from.
	withMFA, _ := ParseToken(makeToken(t, map[string]any{"amr": []string{"pwd", "mfa"}}))
	b := AssessConditionalAccess(withMFA, DeviceState{})
	for _, v := range b.Verdicts {
		if v.Grant != GrantMFA {
			continue
		}
		if !v.Satisfied {
			t.Errorf("amr [pwd mfa] does not satisfy the MFA grant: %q", v.Why)
		}
		if !strings.Contains(v.Why, "prtenrich") {
			t.Errorf("the reason does not say how the claim is obtained: %q", v.Why)
		}
	}
}

// REGISTRATION IS NOT COMPLIANCE, and conflating them is the second way this
// goes wrong.
func TestRegisteringADeviceSatisfiesNothingOnItsOwn(t *testing.T) {
	c, _ := ParseToken(makeToken(t, map[string]any{"amr": []string{"pwd"}}))

	reg := AssessConditionalAccess(c, DeviceState{Registered: true})
	if len(reg.Satisfied()) != 0 {
		t.Errorf("a registered-only device satisfies %v; registration alone "+
			"satisfies no grant control", reg.Satisfied())
	}
	for _, v := range reg.Verdicts {
		if v.Grant != GrantCompliant {
			continue
		}
		if !strings.Contains(v.Why, "registered but NOT compliant") {
			t.Errorf("the compliance verdict does not distinguish the two: %q", v.Why)
		}
		if !strings.Contains(v.Why, "Intune evaluates") {
			t.Errorf("the verdict does not say who decides compliance: %q", v.Why)
		}
	}

	// HYBRID JOIN CANNOT BE REACHED BY ENROLLING, and the verdict must say so
	// rather than leaving it as a box that might be tickable.
	for _, v := range AssessConditionalAccess(c, DeviceState{
		Registered: true, Compliant: true,
	}).Verdicts {
		if v.Grant != GrantHybridJoined {
			continue
		}
		if v.Satisfied {
			t.Error("an Intune-enrolled device is reported as hybrid-joined")
		}
		if !strings.Contains(v.Why, "CANNOT be reached by enrolling") {
			t.Errorf("the verdict does not say hybrid join is out of reach: %q", v.Why)
		}
	}
}

// THE ASSESSMENT SAYS WHAT IT DOES NOT MODEL.
//
// Three of the four most common reasons a PRT sign-in fails anyway are not
// grant controls, so an assessment that listed only grants would read as a
// clean bill of health.
func TestTheAssessmentNamesWhatItCannotSee(t *testing.T) {
	c, _ := ParseToken(makeToken(t, map[string]any{"amr": []string{"pwd", "mfa"}}))
	a := AssessConditionalAccess(c, DeviceState{Registered: true, Compliant: true})
	h := strings.Join(a.Honesty, " ")

	for what, want := range map[string]string{
		"sign-in risk":          "Identity Protection",
		"location conditions":   "SOURCE ADDRESS",
		"why it runs on a peer": "from the peer and not from the controller",
		"per-app policy":        "per-application policy",
		"the forging boundary":  "A PRT IS NOT FORGEABLE",
		"directory logging":     "sign-in and audit logs",
	} {
		if !strings.Contains(h, want) {
			t.Errorf("the honesty block does not cover %s (no %q)", what, want)
		}
	}
	// And it says the technique is quiet on the HOST, not on the directory —
	// the distinction an operator needs before deciding to use it.
	if !strings.Contains(h, "quiet on the host, not on the directory") {
		t.Error("the assessment does not distinguish host telemetry from directory " +
			"telemetry, which is the trade this technique actually makes")
	}
}

// EVERY GRANT GETS A VERDICT AND EVERY VERDICT GIVES A REASON.
func TestEveryGrantIsAssessedWithAReason(t *testing.T) {
	c, _ := ParseToken(makeToken(t, map[string]any{"amr": []string{"pwd"}}))
	a := AssessConditionalAccess(c, DeviceState{})

	want := []Grant{GrantMFA, GrantCompliant, GrantHybridJoined, GrantApprovedApp,
		GrantAppProtect, GrantPwdChange, GrantTerms}
	seen := map[Grant]bool{}
	for _, v := range a.Verdicts {
		seen[v.Grant] = true
		if strings.TrimSpace(v.Why) == "" {
			t.Errorf("%q has no reason; a yes/no with no reason is what sends an "+
				"operator to debug the wrong thing", v.Grant)
		}
		if len(v.Why) < 40 {
			t.Errorf("%q's reason is too short to be one: %q", v.Grant, v.Why)
		}
	}
	for _, g := range want {
		if !seen[g] {
			t.Errorf("the grant %q is not assessed; an omitted control reads as one "+
				"that does not exist", g)
		}
	}
}
