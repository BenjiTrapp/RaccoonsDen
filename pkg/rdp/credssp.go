package rdp

// CredSSP / NLA (MS-CSSP).
//
// The sequence is four messages over the TLS connection, RAW — no TPKT framing,
// which is the first thing that trips an implementation that assumes every RDP
// byte is framed:
//
//  1. client → NTLM NEGOTIATE inside a TSRequest
//  2. server → NTLM CHALLENGE, and its CredSSP version
//  3. client → NTLM AUTHENTICATE + pubKeyAuth (the server's public key, sealed)
//     + clientNonce
//  4. server → pubKeyAuth (its own hash, sealed) — then the client sends the
//     credentials as authInfo
//
// THE PUBLIC-KEY BINDING IS THE WHOLE POINT. Without it, a machine in the middle
// could terminate the TLS session, forward the NTLM exchange untouched and own
// the session. Both sides seal a hash over the server's SubjectPublicKeyInfo
// with keys only the real endpoints derived, so a proxied certificate does not
// match. The hashes are deliberately asymmetric (different magic strings) so a
// reflected client token cannot pass as a server token.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"fmt"
	"io"
	"os"
	"unicode/utf16"

	"internal/sync-mesh/pkg/ntlmv2"
)

// The version this client claims. 6 is what current Windows sends; the nonce and
// hash scheme below exists from version 5 onward, and the code chooses based on
// the version the SERVER reports rather than on the one it asked for.
const credsspVersion = 6

// Measurement switches: both are decided by what the server accepts, not by
// what the specification permits. The outcome is recorded in the test log.
var debugNLA = os.Getenv("RD_NLA_DEBUG") != ""

const (
	clientToServerBinding = "CredSSP Client-To-Server Binding Hash\x00"
	serverToClientBinding = "CredSSP Server-To-Client Binding Hash\x00"
)

type negoDataItem struct {
	NegoToken []byte `asn1:"explicit,tag:0"`
}

type tsRequest struct {
	Version     int            `asn1:"explicit,tag:0"`
	NegoTokens  []negoDataItem `asn1:"optional,explicit,tag:1"`
	AuthInfo    []byte         `asn1:"optional,explicit,tag:2"`
	PubKeyAuth  []byte         `asn1:"optional,explicit,tag:3"`
	ErrorCode   int            `asn1:"optional,explicit,tag:4"`
	ClientNonce []byte         `asn1:"optional,explicit,tag:5"`
}

type tsPasswordCreds struct {
	DomainName []byte `asn1:"explicit,tag:0"`
	UserName   []byte `asn1:"explicit,tag:1"`
	Password   []byte `asn1:"explicit,tag:2"`
}

type tsCredentials struct {
	CredType    int    `asn1:"explicit,tag:0"`
	Credentials []byte `asn1:"explicit,tag:1"`
}

// readTSRequest reads exactly one DER SEQUENCE off the wire and decodes it.
//
// A length-prefixed read is required because CredSSP tokens are not framed: the
// only way to know where one ends is its own DER length. The length is bounded —
// a CredSSP token is a few hundred bytes, and trusting a far-side length field is
// how pkg/vncview ended up with three 4 GiB allocations (Test 112).
func readTSRequest(r io.Reader) (*tsRequest, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("rdp: read CredSSP token header: %w", err)
	}
	if hdr[0] != 0x30 {
		return nil, fmt.Errorf("rdp: CredSSP token starts with %#x, not a DER SEQUENCE (%#x) — "+
			"the server may have closed the connection instead of answering", hdr[0], 0x30)
	}
	body := []byte{hdr[0], hdr[1]}
	n := int(hdr[1])
	if n&0x80 != 0 {
		// Long form: the low bits say how many length bytes follow.
		cnt := n & 0x7F
		if cnt < 1 || cnt > 3 {
			return nil, fmt.Errorf("rdp: CredSSP token declares a %d-byte length, which is "+
				"outside anything this protocol produces", cnt)
		}
		lb := make([]byte, cnt)
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		body = append(body, lb...)
		n = 0
		for _, c := range lb {
			n = n<<8 | int(c)
		}
	}
	const maxToken = 64 * 1024
	if n > maxToken {
		return nil, fmt.Errorf("rdp: CredSSP token claims %d bytes; the ceiling is %d", n, maxToken)
	}
	rest := make([]byte, n)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, fmt.Errorf("rdp: truncated CredSSP token: %w", err)
	}
	body = append(body, rest...)

	var req tsRequest
	if _, err := asn1.Unmarshal(body, &req); err != nil {
		return nil, fmt.Errorf("rdp: decode CredSSP token: %w", err)
	}
	return &req, nil
}

func writeTSRequest(w io.Writer, req *tsRequest) error {
	b, err := asn1.Marshal(*req)
	if err != nil {
		return fmt.Errorf("rdp: encode CredSSP token: %w", err)
	}
	if debugNLA {
		n := len(b)
		if n > 48 {
			n = 48
		}
		fmt.Fprintf(os.Stderr, "  [nla] -> TSRequest %dB nego=%d authInfo=%d pubKeyAuth=%d nonce=%d  head=%x\n",
			len(b), len(req.NegoTokens), len(req.AuthInfo), len(req.PubKeyAuth), len(req.ClientNonce), b[:n])
	}
	_, err = w.Write(b)
	return err
}

// ntStatus names the failures an operator will actually hit, because
// "0xc000006d" is not an answer.
func ntStatus(code int) string {
	switch uint32(code) {
	case 0xC000006D:
		return "STATUS_LOGON_FAILURE — wrong username or password, or the account cannot log on here"
	case 0xC000006E:
		return "STATUS_ACCOUNT_RESTRICTION — the credentials are right but this logon is not allowed (hours, workstation, or no Remote Desktop Users membership)"
	case 0xC0000071:
		return "STATUS_PASSWORD_EXPIRED"
	case 0xC0000072:
		return "STATUS_ACCOUNT_DISABLED"
	case 0xC000018D:
		return "STATUS_TRUSTED_RELATIONSHIP_FAILURE"
	case 0xC000019B:
		return "STATUS_TRUSTED_DOMAIN_FAILURE"
	case 0xC0000234:
		return "STATUS_ACCOUNT_LOCKED_OUT"
	case 0x8009030C:
		return "SEC_E_LOGON_DENIED"
	default:
		return fmt.Sprintf("NTSTATUS %#08x", uint32(code))
	}
}

// authenticate runs the CredSSP exchange. On return the connection carries an
// authenticated session and the client may begin MCS.
func (c *Client) authenticate() error {
	pubKey, err := c.publicKeyDER()
	if err != nil {
		return err
	}

	// ── 1. NEGOTIATE ──
	negotiate := ntlmv2.NegotiateSealed()
	if err := writeTSRequest(c.conn, &tsRequest{
		Version:    credsspVersion,
		NegoTokens: []negoDataItem{{NegoToken: negotiate}},
	}); err != nil {
		return fmt.Errorf("rdp: send CredSSP negotiate: %w", err)
	}

	// ── 2. CHALLENGE ──
	resp, err := readTSRequest(c.conn)
	if err != nil {
		return err
	}
	if resp.ErrorCode != 0 {
		return fmt.Errorf("rdp: server refused the authentication context: %s", ntStatus(resp.ErrorCode))
	}
	if len(resp.NegoTokens) == 0 {
		return fmt.Errorf("rdp: server answered the negotiate with no NTLM token")
	}
	challengeBytes := resp.NegoTokens[0].NegoToken
	challenge, err := ntlmv2.ParseChallenge(challengeBytes)
	if err != nil {
		return fmt.Errorf("rdp: %w", err)
	}
	c.credsspVersion = resp.Version
	if debugNLA {
		fmt.Fprintf(os.Stderr, "  [nla] Server-CredSSP-Version=%d Challenge-Flags=%#08x TargetName=%q TargetInfo=%dB\n",
			resp.Version, challenge.Flags, challenge.TargetName, len(challenge.TargetInfo))
	}

	// ── 3. AUTHENTICATE + pubKeyAuth ──
	//
	// The MIC is sent. MEASURED as optional — this server authenticates an
	// exchange without one — but a Windows client sends it, and looking like a
	// Windows client costs nothing here.
	sealed, err := ntlmv2.AuthenticateSealedRandom(ntlmv2.Credentials{
		User:        c.cfg.Username,
		Domain:      c.cfg.Domain,
		Password:    c.cfg.Password,
		Workstation: c.cfg.Workstation,
	}, challenge, ntlmv2.SealOptions{
		NegotiateMessage: negotiate,
		ChallengeMessage: challengeBytes,
		OSVersion:        ntlmv2.DefaultOSVersion,
		WithMIC:          true,
	})
	if err != nil {
		return fmt.Errorf("rdp: build NTLM authenticate: %w", err)
	}

	if debugNLA {
		fmt.Fprintf(os.Stderr, "  [nla] unsere Flags=%#08x Authenticate=%dB MIC=%v\n",
			sealed.Flags, len(sealed.Authenticate), true)
	}
	clientSealer, err := ntlmv2.NewSealer(sealed.ClientSigningKey, sealed.ClientSealingKey)
	if err != nil {
		return err
	}
	serverSealer, err := ntlmv2.NewSealer(sealed.ServerSigningKey, sealed.ServerSealingKey)
	if err != nil {
		return err
	}

	// The binding differs by CredSSP version, and the SERVER's version decides.
	// Version 2-4 seal the public key itself; 5 and later seal a hash over a
	// client nonce, which is what stops a token from one session being replayed
	// into another.
	var nonce []byte
	var binding []byte
	if c.credsspVersion >= 5 {
		nonce = make([]byte, 32)
		if _, err := rand.Read(nonce); err != nil {
			return fmt.Errorf("rdp: client nonce: %w", err)
		}
		binding = bindingHash(clientToServerBinding, nonce, pubKey)
	} else {
		binding = pubKey
	}

	if err := writeTSRequest(c.conn, &tsRequest{
		Version:     credsspVersion,
		NegoTokens:  []negoDataItem{{NegoToken: sealed.Authenticate}},
		PubKeyAuth:  clientSealer.Wrap(binding),
		ClientNonce: nonce,
	}); err != nil {
		return fmt.Errorf("rdp: send CredSSP authenticate: %w", err)
	}

	// ── 4. server's pubKeyAuth ──
	resp, err = readTSRequest(c.conn)
	if err != nil {
		return fmt.Errorf("rdp: the server closed the connection after the NTLM "+
			"authenticate, which is what it does when the credentials are refused: %w", err)
	}
	if resp.ErrorCode != 0 {
		return fmt.Errorf("rdp: authentication refused: %s", ntStatus(resp.ErrorCode))
	}
	if len(resp.PubKeyAuth) == 0 {
		return fmt.Errorf("rdp: server did not return a public-key confirmation, so the " +
			"channel cannot be bound and a machine-in-the-middle cannot be ruled out")
	}
	got, err := serverSealer.Unwrap(resp.PubKeyAuth)
	if err != nil {
		return fmt.Errorf("rdp: server's public-key confirmation: %w", err)
	}
	var want []byte
	if c.credsspVersion >= 5 {
		want = bindingHash(serverToClientBinding, nonce, pubKey)
	} else {
		// Versions below 5 return the public key with its first byte incremented.
		want = append([]byte{}, pubKey...)
		want[0]++
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("rdp: the server's public-key confirmation does not match its own "+
			"certificate (%d vs %d bytes) — the TLS session is being terminated by something "+
			"in between", len(got), len(want))
	}

	// ── credentials ──
	creds, err := asn1.Marshal(tsPasswordCreds{
		DomainName: utf16leBytes(c.cfg.Domain),
		UserName:   utf16leBytes(c.cfg.Username),
		Password:   utf16leBytes(c.cfg.Password),
	})
	if err != nil {
		return err
	}
	tsc, err := asn1.Marshal(tsCredentials{CredType: 1, Credentials: creds})
	if err != nil {
		return err
	}
	if err := writeTSRequest(c.conn, &tsRequest{
		Version:  credsspVersion,
		AuthInfo: clientSealer.Wrap(tsc),
	}); err != nil {
		return fmt.Errorf("rdp: send credentials: %w", err)
	}

	c.authenticated = true
	return nil
}

func bindingHash(magic string, nonce, pubKey []byte) []byte {
	h := sha256.New()
	h.Write([]byte(magic))
	h.Write(nonce)
	h.Write(pubKey)
	return h.Sum(nil)
}

// utf16leBytes encodes s as UTF-16LE. RDP and CredSSP carry every string this
// way; an empty string stays empty rather than becoming two zero bytes, because
// a local account has no domain and a two-byte "domain" is not the same thing as
// none.
func utf16leBytes(s string) []byte {
	if s == "" {
		return []byte{}
	}
	u := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(u)*2)
	for _, r := range u {
		out = append(out, byte(r), byte(r>>8))
	}
	return out
}
