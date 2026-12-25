package credentialFetcher

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/budget"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/config"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/outcome"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/trade"
	credentialproviderV1 "k8s.io/kubelet/pkg/apis/credentialprovider/v1"
)

const maxAnswer = 4 << 20

// StoreCredentialFetcher trades the app's cluster token for a token of the
// app's own sign-in, signs in to the store with it, reads the one login that
// sign-in names, and ends the sign-in.
type StoreCredentialFetcher struct {
	cfg       *config.Configuration
	userAgent string
	now       func() time.Time
	// dial is the network, or what a test puts in its place.
	dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// NewStoreCredentialFetcher returns a fetcher for the settings.
func NewStoreCredentialFetcher(cfg *config.Configuration, userAgent string) *StoreCredentialFetcher {
	return &StoreCredentialFetcher{cfg: cfg, userAgent: userAgent, now: time.Now}
}

// road is a service's addresses, all of which lead to the same service. at is
// the one to ask next: the first in the settings, then the one that answered.
type road struct {
	addresses []string
	at, moved int
	took      time.Duration // by its calls, each counted for no longer than it may last
}

// ask makes one call, at the next address after every one that was down. The
// first yes or no is the service's answer: a no is never taken elsewhere, or
// the next one could undo it. When all were down, the last one's reason
// stands. Once the time is up, every further call fails at once.
func (r *road) ask(call func(address string) outcome.Reason) {
	for tried := 1; ; tried++ {
		begun := time.Now()
		reason := call(r.addresses[r.at])
		r.took += min(time.Since(begun), budget.Call)
		if reason.Kind() != outcome.Down || tried == len(r.addresses) {
			return
		}
		r.at = (r.at + 1) % len(r.addresses)
		r.moved++
	}
}

// client connects to one address and to nothing else. Whichever it is, the
// certificate must be for the host in the URL.
func (f *StoreCredentialFetcher) client(address string) *http.Client {
	c := trade.NewHTTPClient(f.cfg.Roots, budget.Call, address)
	if t, ok := c.Transport.(*http.Transport); ok {
		dial := t.DialContext
		if f.dial != nil {
			dial = func(ctx context.Context, network, _ string) (net.Conn, error) { return f.dial(ctx, network, address) }
		}
		t.DialContext = func(ctx context.Context, network, host string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, budget.Connect)
			defer cancel()
			return dial(ctx, network, host)
		}
		t.TLSHandshakeTimeout = budget.Connect
	}
	return c
}

// Fetch makes the three calls that decide. It asks nobody when they begin too
// late: a service that would say no could then be reported as down. For the same
// reason it says "down" only when the services had their time: not when a signal
// stopped the program, or when it was held up for longer than budget.Own.
func (f *StoreCredentialFetcher) Fetch(ctx context.Context, serviceAccountToken, registry, repository string) (auth *credentialproviderV1.AuthConfig, o outcome.Outcome, end func(context.Context, *outcome.Outcome)) {
	identity, store := &road{addresses: f.cfg.Identity.ConnectTo}, &road{addresses: f.cfg.Store.ConnectTo}
	deadline, ok := ctx.Deadline()
	if !ok {
		return nil, outcome.Outcome{Reason: outcome.InternalError}, nil
	}
	if time.Until(deadline) < budget.Decide-budget.Begin {
		return nil, outcome.Outcome{Reason: outcome.RequestRefused}, nil
	}
	begun := time.Now()
	defer func() {
		own := time.Since(begun) - identity.took - store.took
		if o.Reason.Kind() == outcome.Down && (own > budget.Own || errors.Is(ctx.Err(), context.Canceled)) {
			o.Reason = outcome.OutOfTime
		}
	}()
	appToken, o := f.trade(ctx, identity, serviceAccountToken)
	if o.Reason != outcome.LoginServed {
		o.Moved = identity.moved
		return nil, o, nil
	}
	s, o := f.signIn(ctx, store, appToken)
	if o.Reason != outcome.LoginServed {
		o.Moved = identity.moved + store.moved
		return nil, o, nil
	}
	document, reason, status := f.read(ctx, store, s)
	switch reason {
	case outcome.LoginServed:
		auth, o.Reason = pick(document, registry, repository)
	case outcome.NoLoginNamed:
		o.Reason = reason
	default:
		o = outcome.Outcome{Reason: reason, Step: outcome.Read, Status: status}
	}
	o.SignedIn, o.Moved = true, identity.moved+store.moved
	return auth, o, func(ctx context.Context, o *outcome.Outcome) {
		o.Ended = f.end(ctx, store, s)
		o.Moved = identity.moved + store.moved
	}
}

// trade is the first call. LoginServed stands for "go on".
func (f *StoreCredentialFetcher) trade(ctx context.Context, identity *road, clusterToken string) (token string, o outcome.Outcome) {
	identity.ask(func(address string) outcome.Reason {
		token, o = f.tradeAt(ctx, address, clusterToken)
		return o.Reason
	})
	return token, o
}

func (f *StoreCredentialFetcher) tradeAt(ctx context.Context, address, clusterToken string) (string, outcome.Outcome) {
	ctx, cancel := context.WithTimeout(ctx, budget.Call)
	defer cancel()
	r := trade.Do(ctx, f.client(address), f.cfg.Identity.TokenEndpoint, clusterToken, f.userAgent)
	o := outcome.Outcome{Step: outcome.Trade, Status: r.Status}
	switch r.Failure {
	case trade.NoFailure:
		return r.Token, outcome.Outcome{Reason: outcome.LoginServed}
	case trade.TLS:
		o.Reason = outcome.IdentityUntrusted
	case trade.BadResponse:
		o.Reason = outcome.IdentityUnreadable
	case trade.HTTPError:
		o.Reason = outcome.IdentityError
		if isNo(r.Status) && !(r.Status == http.StatusBadRequest && saysLater(r.OAuth)) {
			o.Reason = outcome.IdentityRefused
			o.TokenAge = f.age(clusterToken)
		}
	default:
		o.Reason = outcome.IdentityUnreachable
	}
	return "", o
}

// isNo reports whether a status is a decision about this app: the request is
// not good, not signed in, not allowed, or names something that is not there.
// Every other status but 200 is about the service itself (it is sealed, busy,
// broken, moved) and decides nothing.
func isNo(status int) bool {
	switch status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
		return true
	}
	return false
}

// saysLater reports whether an OAuth error speaks of the service. It counts
// with a 400 alone, the status OAuth gives its errors: a 401, 403 or 404 is a
// no, whatever its text says.
func saysLater(e trade.OAuthError) bool {
	return e.Code() == "server_error" || e.Code() == "temporarily_unavailable"
}

// age is how old the cluster token is by its own word, 0 if it does not say.
// The kubelet may hand over a token it has kept for most of an hour, and an
// identity service can refuse one for its age alone: the number tells such a
// refusal from others. Nothing is decided by it.
func (f *StoreCredentialFetcher) age(token string) time.Duration {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return 0
	}
	var claims struct {
		IssuedAt float64 `json:"iat"`
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(raw, &claims) != nil || claims.IssuedAt <= 0 || claims.IssuedAt > 1<<40 {
		return 0
	}
	return max(0, f.now().Sub(time.Unix(int64(claims.IssuedAt), 0)))
}

// cannotCheck reports whether a store's no at the sign-in says that the store
// could not get the identity service's keys, and so could not check the token.
// OpenBao gives this the status of a refusal, 400, and only the words differ:
// the first when it has no keys yet (it was just started), the second when it
// has none for this token (they were changed). Any other words, and any words
// it uses one day instead, are a refusal: tests/machine asks the real store.
// They count with a 400 alone: a 401, 403 or 404 is a no, whatever it says.
// The words are compared here and go nowhere.
func cannotCheck(answer []byte) bool {
	var a struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(answer, &a) != nil || len(a.Errors) != 1 {
		return false
	}
	return strings.HasPrefix(a.Errors[0], "error configuring token validator: keyset configuration error: ") ||
		strings.HasPrefix(a.Errors[0], "error validating token: error verifying token signature: fetching keys ")
}

// session is a sign-in at the store, and the login it names.
type session struct{ token, vault, name string }

// signIn is the second call.
func (f *StoreCredentialFetcher) signIn(ctx context.Context, store *road, appToken string) (s session, o outcome.Outcome) {
	store.ask(func(address string) outcome.Reason {
		s, o = f.signInAt(ctx, address, appToken)
		return o.Reason
	})
	return s, o
}

func (f *StoreCredentialFetcher) signInAt(ctx context.Context, address, appToken string) (session, outcome.Outcome) {
	body, err := json.Marshal(map[string]string{"role": f.cfg.Store.SignInRole, "jwt": appToken})
	if err != nil {
		return session{}, outcome.Outcome{Reason: outcome.InternalError}
	}
	answer, reason, status := f.call(ctx, address, http.MethodPost, "auth/"+f.cfg.Store.SignInMount+"/login", "", body)
	o := outcome.Outcome{Reason: reason, Step: outcome.SignIn, Status: status}
	if reason == outcome.StoreRefused && status == http.StatusBadRequest && cannotCheck(answer) {
		o.Reason = outcome.StoreCannotCheck
	}
	if reason != outcome.LoginServed {
		return session{}, o
	}
	var in struct {
		Auth *struct {
			Token    string `json:"client_token"`
			Metadata struct {
				Vault string `json:"vault"`
				Name  string `json:"name"`
			} `json:"metadata"`
		} `json:"auth"`
	}
	if json.Unmarshal(answer, &in) != nil || in.Auth == nil || !isHeader(in.Auth.Token) {
		o.Reason = outcome.StoreUnreadable
		return session{}, o
	}
	return session{in.Auth.Token, in.Auth.Metadata.Vault, in.Auth.Metadata.Name}, outcome.Outcome{Reason: outcome.LoginServed}
}

// read is the third call. The two names must be plain ones: the store would
// refuse any other path than the login's own, and none is asked for.
func (f *StoreCredentialFetcher) read(ctx context.Context, store *road, s session) (document string, reason outcome.Reason, status int) {
	if !isName(s.vault) || !isName(s.name) {
		return "", outcome.NoLoginNamed, 0
	}
	store.ask(func(address string) outcome.Reason {
		document, reason, status = f.readAt(ctx, address, s)
		return reason
	})
	return document, reason, status
}

func (f *StoreCredentialFetcher) readAt(ctx context.Context, address string, s session) (string, outcome.Reason, int) {
	answer, reason, status := f.call(ctx, address, http.MethodGet, f.cfg.Store.LoginsMount+"/data/"+s.vault+"/"+s.name, s.token, nil)
	if reason == outcome.StoreRefused && status == http.StatusNotFound {
		reason = outcome.LoginNotThere
	}
	if reason != outcome.LoginServed {
		return "", reason, status
	}
	var got struct {
		Data *struct {
			Data map[string]json.RawMessage `json:"data"`
		} `json:"data"`
	}
	if json.Unmarshal(answer, &got) != nil || got.Data == nil {
		return "", outcome.StoreUnreadable, status
	}
	var document string
	if json.Unmarshal(got.Data.Data[f.cfg.Store.LoginsField], &document) != nil {
		return "", outcome.LoginUnusable, status
	}
	return document, outcome.LoginServed, status
}

// end is the last call: the store's token is of no use after it. It decides
// nothing, so all addresses together have the time of one.
func (f *StoreCredentialFetcher) end(ctx context.Context, store *road, s session) bool {
	ctx, cancel := context.WithTimeout(ctx, budget.Call)
	defer cancel()
	var reason outcome.Reason
	store.ask(func(address string) outcome.Reason {
		_, reason, _ = f.call(ctx, address, http.MethodPost, "auth/token/revoke-self", s.token, []byte("{}"))
		return reason
	})
	return reason == outcome.LoginServed
}

// call asks the store for one path at one address. It returns the answer's body, whether the
// store said yes (LoginServed), no (StoreRefused) or nothing, and the status.
// A transport error's text is dropped here.
func (f *StoreCredentialFetcher) call(ctx context.Context, address, method, path, token string, body []byte) ([]byte, outcome.Reason, int) {
	ctx, cancel := context.WithTimeout(ctx, budget.Call)
	defer cancel()
	base, err := url.Parse(f.cfg.Store.URL)
	if err != nil {
		return nil, outcome.InternalError, 0
	}
	req, err := http.NewRequestWithContext(ctx, method, base.JoinPath("v1", path).String(), bytes.NewReader(body))
	if err != nil {
		return nil, outcome.InternalError, 0
	}
	req.Header.Set("User-Agent", f.userAgent)
	req.Header.Set("X-Vault-Namespace", f.cfg.Store.Namespace)
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := f.client(address).Do(req)
	if err != nil {
		if trade.Classify(err) == trade.TLS {
			return nil, outcome.StoreUntrusted, 0
		}
		return nil, outcome.StoreUnreachable, 0
	}
	defer func() { _ = resp.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	switch {
	case isNo(resp.StatusCode):
		return answer, outcome.StoreRefused, resp.StatusCode
	case resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent:
		return nil, outcome.StoreError, resp.StatusCode
	case err != nil || len(answer) > maxAnswer:
		return nil, outcome.StoreUnreadable, resp.StatusCode
	}
	return answer, outcome.LoginServed, resp.StatusCode
}

// isName takes what a vault or a login can be called. The word that stands
// for "no login", "-", is none.
func isName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	letters := false
	for _, c := range []byte(s) {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			letters = true
		case c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return letters
}

// isHeader takes what can stand in a header as one word.
func isHeader(s string) bool {
	for _, c := range []byte(s) {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return s != ""
}
