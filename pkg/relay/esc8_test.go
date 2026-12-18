package relay

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestEnrollBodyCarriesCSRAndTemplate(t *testing.T) {
	body := enrollBody("-----BEGIN CERTIFICATE REQUEST-----\nabc\n-----END CERTIFICATE REQUEST-----", "Machine")
	if !strings.Contains(body, "Mode=newreq") {
		t.Fatalf("missing Mode=newreq")
	}
	if !strings.Contains(body, "CertificateTemplate%3AMachine") {
		t.Fatalf("template not url-encoded into CertAttrib: %s", body)
	}
	if !strings.Contains(body, "CertRequest=") {
		t.Fatalf("missing CertRequest")
	}
}

func TestParseReqID(t *testing.T) {
	ok := `<a href="certnew.cer?ReqID=42&Enc=bin">Download</a>`
	if id, err := parseReqID(ok); err != nil || id != 42 {
		t.Fatalf("parseReqID(ok) = %d, %v", id, err)
	}
	if _, err := parseReqID("the request was denied"); err == nil {
		t.Fatalf("expected denial error")
	}
	if _, err := parseReqID("nothing here"); err == nil {
		t.Fatalf("expected no-ReqID error")
	}
}

func TestParseIssuedCertBase64AndPEM(t *testing.T) {
	der := selfSignedDER(t)
	// base64 form (Enc=b64)
	b64 := base64.StdEncoding.EncodeToString(der)
	pemOut, err := parseIssuedCert([]byte(b64))
	if err != nil || !strings.Contains(pemOut, "BEGIN CERTIFICATE") {
		t.Fatalf("parseIssuedCert(b64): %v", err)
	}
	// already-PEM form
	again, err := parseIssuedCert([]byte(pemOut))
	if err != nil || again != pemOut {
		t.Fatalf("parseIssuedCert(pem) mismatch: %v", err)
	}
	if _, err := parseIssuedCert([]byte("!!not base64!!")); err == nil {
		t.Fatalf("expected decode error")
	}
}

func TestESC8RelayAPReqAgainstFakeCertsrv(t *testing.T) {
	der := selfSignedDER(t)
	var gotAuth, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/certfnsh.asp"):
			gotAuth = r.Header.Get("Authorization")
			buf, _ := io.ReadAll(r.Body)
			gotBody = string(buf)
			w.Write([]byte(`<html>location="certnew.cer?ReqID=7&Enc=bin"</html>`))
		case strings.Contains(r.URL.Path, "certnew.cer"):
			if r.URL.Query().Get("ReqID") != "7" {
				t.Errorf("cert fetch ReqID = %q, want 7", r.URL.Query().Get("ReqID"))
			}
			w.Write([]byte(base64.StdEncoding.EncodeToString(der)))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tgt, err := NewESC8Target(srv.URL+"/certsrv", "Machine",
		WithESC8Doer(srv.Client()), WithESC8Subject("DC01$"))
	if err != nil {
		t.Fatalf("NewESC8Target: %v", err)
	}
	apreq := fakeAPReq()
	if err := tgt.RelayAPReq(apreq); err != nil {
		t.Fatalf("RelayAPReq: %v", err)
	}
	res := tgt.Result()
	if res == nil || res.RequestID != 7 {
		t.Fatalf("result = %+v", res)
	}
	if !strings.Contains(res.CertPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("no cert issued")
	}
	if !strings.Contains(res.PrivateKeyPEM, "BEGIN PRIVATE KEY") {
		t.Fatalf("no private key emitted")
	}
	if !strings.HasPrefix(gotAuth, "Negotiate ") {
		t.Fatalf("Authorization header = %q, want Negotiate", gotAuth)
	}
	if !strings.Contains(gotBody, "CertRequest=") || !strings.Contains(gotBody, "CertificateTemplate%3AMachine") {
		t.Fatalf("enrollment body malformed: %s", gotBody)
	}
	// second use must fail (one-shot)
	if err := tgt.RelayAPReq(apreq); err == nil {
		t.Fatalf("expected one-shot error on reuse")
	}
}

func TestESC8Rejects401(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	tgt, _ := NewESC8Target(srv.URL+"/certsrv", "Machine", WithESC8Doer(srv.Client()))
	err := tgt.RelayAPReq(fakeAPReq())
	if err == nil || !strings.Contains(err.Error(), "EPA") {
		t.Fatalf("expected EPA/401 error, got %v", err)
	}
}

func selfSignedDER(t *testing.T) []byte {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "DC01"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(0, 0).Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	return der
}
