// Package trade is squawk's one request, for any program: it trades a
// workload's own signed token (a Kubernetes service account token, say) for
// an access token at an OAuth 2.0 token endpoint. The grant is client
// credentials with a JWT as the client's assertion (RFC 7523, section 2.2),
// and the assertion alone says which client asks: no client_id, no secret,
// no Authorization header.
//
// An outcome other than a token is a code from a closed list, a status and
// nothing else. The endpoint's text, a library's error, an address or a
// certificate's name has no way into a Result; only Token carries text from
// the endpoint, and the caller must keep it out of every output.
//
// The standard library only.
package trade

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const maxBodyLen = 64 << 10

// maxExpiresIn is the largest expires_in accepted: the largest whole number
// of seconds a time.Duration holds. A larger value cannot be turned into a
// lifetime without wrapping, so its answer is a bad response.
const maxExpiresIn = int64(math.MaxInt64 / int64(time.Second))

// The request's three parameters (the only ones sent).
const (
	grantType           = "client_credentials"
	clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// Failure is the closed list of reasons a request brought no token. The zero
// value means it brought one.
type Failure struct{ c uint8 }

// The closed list of failures.
var (
	NoFailure   = Failure{0}
	DNS         = Failure{1} // the endpoint's name was not found
	Connect     = Failure{2} // no connection, or one that broke before an answer
	Timeout     = Failure{3} // no answer in time
	TLS         = Failure{4} // the endpoint's certificate or handshake was not accepted
	HTTPError   = Failure{5} // an answer whose status is not 200
	BadResponse = Failure{6} // a 200 that is no usable token answer
)

var failureNames = [...]string{"", "dns", "connect", "timeout", "tls", "http_error", "bad_response"}

// Code returns the failure's fixed name ("" for no failure).
func (f Failure) Code() string { return failureNames[f.c] }

// OAuthError is the closed list of OAuth error codes: RFC 6749 section 5.2's
// token-endpoint codes, server_error, temporarily_unavailable, and other. The
// zero value means absent.
type OAuthError struct{ c uint8 }

var oauthNames = [...]string{
	"", "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
	"unsupported_grant_type", "invalid_scope", "server_error", "temporarily_unavailable",
	"other",
}

// OAuthOther stands for any error answer whose code is not on the list.
var OAuthOther = OAuthError{uint8(len(oauthNames) - 1)}

// OAuthErrorFromCode maps a code from an error answer to the closed list. The
// argument is compared with the list and never kept: an unlisted value
// becomes OAuthOther.
func OAuthErrorFromCode(code string) OAuthError {
	for i := 1; i < len(oauthNames)-1; i++ {
		if oauthNames[i] == code {
			return OAuthError{uint8(i)}
		}
	}
	return OAuthOther
}

// Code returns the error's fixed name ("" when absent).
func (o OAuthError) Code() string { return oauthNames[o.c] }

// Result is the outcome of one request.
type Result struct {
	Token     string // the access token; empty unless Failure is NoFailure
	ExpiresIn int64  // seconds, above 0 with a token
	Failure   Failure
	Status    int        // the answer's HTTP status; 0 when there was no answer
	OAuth     OAuthError // zero unless Failure is HTTPError
}

// NewHTTPClient builds the client for a token endpoint: TLS verified against
// roots only, TLS 1.2 or later, no proxy (environment proxy settings are
// ignored), no redirects followed, no connection reuse.
//
// connectTo, when it is not empty, is the one address ("192.0.2.1:443") every
// connection goes to, whatever host the URL names; no name is then looked up,
// and the certificate is still checked for the URL's host.
func NewHTTPClient(roots *x509.CertPool, timeout time.Duration, connectTo string) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	dial := dialer.DialContext
	if connectTo != "" {
		dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, connectTo)
		}
	}
	tr := &http.Transport{
		Proxy:                  nil,
		DialContext:            dial,
		TLSClientConfig:        &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Do sends the one request the endpoint documents: a form POST of grant_type,
// client_assertion_type and client_assertion. userAgent is how the caller
// names itself to the endpoint.
func Do(ctx context.Context, client *http.Client, endpoint, assertion, userAgent string) Result {
	form := url.Values{}
	form.Set("grant_type", grantType)
	form.Set("client_assertion_type", clientAssertionType)
	form.Set("client_assertion", assertion)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Result{Failure: Connect}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		return Result{Failure: Classify(err)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyLen+1))
	_ = resp.Body.Close()
	res := Result{Status: resp.StatusCode}
	if resp.StatusCode != http.StatusOK {
		res.Failure = HTTPError
		res.OAuth = oauthCode(body)
		return res
	}
	if err != nil || len(body) > maxBodyLen {
		res.Failure = BadResponse
		return res
	}
	var ok struct {
		AccessToken *string      `json:"access_token"`
		ExpiresIn   *json.Number `json:"expires_in"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	if dec.Decode(&ok) != nil || ok.AccessToken == nil || ok.ExpiresIn == nil {
		res.Failure = BadResponse
		return res
	}
	exp, err := ok.ExpiresIn.Int64()
	if err != nil || exp <= 0 || exp > maxExpiresIn || !printable(*ok.AccessToken) {
		res.Failure = BadResponse
		return res
	}
	res.Token = *ok.AccessToken
	res.ExpiresIn = exp
	return res
}

func printable(s string) bool {
	if s == "" || len(s) > maxBodyLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// oauthCode maps an error answer's "error" member to the closed list; any
// other answer (not JSON, no member, an unlisted code) is "other".
func oauthCode(body []byte) OAuthError {
	var e struct {
		Error *string `json:"error"`
	}
	if len(body) > maxBodyLen || json.Unmarshal(body, &e) != nil || e.Error == nil {
		return OAuthOther
	}
	return OAuthErrorFromCode(*e.Error)
}

// Classify turns an error of a client made by NewHTTPClient into a Failure.
// The error itself, whose text may hold the URL, an address or a
// certificate's names, is dropped here.
func Classify(err error) Failure {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return DNS
	}
	var verr *tls.CertificateVerificationError
	var uae x509.UnknownAuthorityError
	var hne x509.HostnameError
	var cie x509.CertificateInvalidError
	var rhe tls.RecordHeaderError
	var ale tls.AlertError
	if errors.As(err, &verr) || errors.As(err, &uae) || errors.As(err, &hne) ||
		errors.As(err, &cie) || errors.As(err, &rhe) || errors.As(err, &ale) {
		return TLS
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return Timeout
	}
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return Timeout
	}
	return Connect
}
