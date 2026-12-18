package osint

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// httpUA is a neutral, common User-Agent. These are passive public-API/CT-log
// fetches; the string carries no framework attribution (OPSEC).
const httpUA = "Mozilla/5.0 (compatible; recon/1.0)"

const maxBody = 8 << 20 // 8 MiB cap on any provider response

// getJSON performs a GET and decodes the JSON body into v. basicUser/basicPass,
// when non-empty, add HTTP basic auth. Non-2xx yields an error carrying the
// status; 404 is normalised to a "no data" error so callers can treat an
// un-indexed IP as empty rather than a failure.
func getJSON(ctx context.Context, c *http.Client, url string, v interface{}, basicUser, basicPass string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", httpUA)
	req.Header.Set("Accept", "application/json")
	if basicUser != "" || basicPass != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}
	return doJSONReq(ctx, c, req, v)
}

// httpStatusError is the typed form of a non-2xx answer, so a caller that needs
// to tell 401 from 429 can do so with errors.As instead of parsing the message.
// Its text is the normalised one doJSONReq has always produced: 404 ⇒
// "no data (404)", anything else ⇒ "HTTP <code>".
type httpStatusError struct{ Code int }

func (e *httpStatusError) Error() string {
	if e.Code == http.StatusNotFound {
		return "no data (404)"
	}
	return fmt.Sprintf("HTTP %d", e.Code)
}

// doRawReq executes a caller-built request and returns the body (capped at
// maxBody) with the response Content-Type, for endpoints whose answer is not
// always JSON. It applies the status normalisation doJSONReq documents; a
// non-2xx answer is an *httpStatusError.
func doRawReq(ctx context.Context, c *http.Client, req *http.Request) ([]byte, string, error) {
	resp, err := c.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", &httpStatusError{Code: resp.StatusCode}
	}
	return body, resp.Header.Get("Content-Type"), nil
}

// doJSONReq executes a caller-built request (used when custom headers such as
// RapidAPI keys are needed) and decodes the JSON body into v. It applies the
// same status normalisation as getJSON: 404 ⇒ "no data", other non-2xx ⇒ error.
func doJSONReq(ctx context.Context, c *http.Client, req *http.Request, v interface{}) error {
	body, _, err := doRawReq(ctx, c, req)
	if err != nil {
		return err
	}
	if v == nil {
		return nil
	}
	return json.Unmarshal(body, v)
}
