package credentialFetcher_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/config"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/credentialFetcher"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/outcome"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/provider"
	credentialproviderV1 "k8s.io/kubelet/pkg/apis/credentialprovider/v1"
)

// answerBy leaves the program a second of its 30 for its start and its end. The
// 30 themselves are held on the built program, in cmd/time_test.go: here is what
// the services can do, in many more ways than a real clock has time for.
const answerBy = 29 * time.Second

// slowKubelet hands the request over late and takes the answer slowly.
type slowKubelet struct {
	request, answer time.Duration
	answered        bool
}

func (k *slowKubelet) ReadRequest(ctx context.Context) (*credentialproviderV1.CredentialProviderRequest, error) {
	select {
	case <-time.After(k.request):
		return &credentialproviderV1.CredentialProviderRequest{Image: "registry.example.com/app", ServiceAccountToken: "x.y.z"}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (k *slowKubelet) WriteResponse(context.Context, *credentialproviderV1.CredentialProviderResponse) error {
	time.Sleep(k.answer)
	k.answered = true
	return nil
}

// queued is one end of a pipe that takes what is written without waiting for
// the other end to read, as the network does. Without it, two ends that say
// goodbye at once wait for each other under a lock, and the test's clock stands.
type queued struct {
	net.Conn
	out  chan []byte
	done chan bool
	once sync.Once
}

func newQueued(c net.Conn) *queued {
	q := &queued{Conn: c, out: make(chan []byte, 99), done: make(chan bool)}
	go func() {
		defer func() { _ = c.Close() }()
		for open := true; open || len(q.out) > 0; {
			select {
			case b := <-q.out:
				_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
				if _, err := c.Write(b); err != nil {
					return
				}
			case <-q.done:
				open = false
				if len(q.out) == 0 {
					return
				}
			}
		}
	}()
	return q
}

func (q *queued) Write(b []byte) (int, error) {
	select {
	case <-q.done:
		return 0, net.ErrClosed
	case q.out <- bytes.Clone(b):
		return len(b), nil
	}
}
func (q *queued) SetWriteDeadline(time.Time) error { return nil }
func (q *queued) SetDeadline(t time.Time) error    { return q.SetReadDeadline(t) }
func (q *queued) Close() error {
	q.once.Do(func() { close(q.done) })
	return nil
}

// oneConn is a listener with one connection.
type oneConn struct{ c chan net.Conn }

func (l oneConn) Accept() (net.Conn, error) {
	if c, ok := <-l.c; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}
func (oneConn) Close() error   { return nil }
func (oneConn) Addr() net.Addr { return &net.UnixAddr{} }

// What an address does with every call.
const (
	lost   = "lost"   // no connection comes about
	silent = "silent" // it takes the request and never answers
	broken = "broken" // it says 502 at the last moment
	late   = "late"   // it gives the good answer at the last moment
	no     = "no"     // it refuses at once
)

const almost = 4900 * time.Millisecond // of the 5 seconds that a call may take

// timed runs one download on a clock that moves only when everybody waits, so
// that what is measured is what the program waits for, exactly.
func timed(t *testing.T, before time.Duration, k *slowKubelet, identity, store []string) (took time.Duration, o outcome.Outcome, endAsked bool) {
	t.Helper()
	start := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"sign-in.example.com", "store.example.com"}, NotBefore: start.Add(-time.Hour), NotAfter: start.Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Configuration{Roots: x509.NewCertPool()}
	cfg.Roots.AddCert(cert)
	cfg.Identity.TokenEndpoint = "https://sign-in.example.com/token"
	cfg.Store = config.StoreConfiguration{URL: "https://store.example.com", Namespace: "n", SignInMount: "door", SignInRole: "r", LoginsMount: "logins", LoginsField: "text"}
	does := map[string]string{}
	for i, d := range identity {
		a := "192.0.2.1:" + strconv.Itoa(i+1)
		cfg.Identity.ConnectTo, does[a] = append(cfg.Identity.ConnectTo, a), d
	}
	for i, d := range store {
		a := "192.0.2.2:" + strconv.Itoa(i+1)
		cfg.Store.ConnectTo, does[a] = append(cfg.Store.ConnectTo, a), d
	}
	asked := make(chan bool, 99)
	var mu sync.Mutex
	var servers []*http.Server
	f := credentialFetcher.NewStoreCredentialFetcher(cfg, "test")
	f.SetDial(func(ctx context.Context, _, address string) (net.Conn, error) {
		if does[address] == lost {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		ours, theirs := net.Pipe()
		l := oneConn{make(chan net.Conn, 1)}
		l.c <- newQueued(theirs)
		close(l.c)
		s := &http.Server{ErrorLog: log.New(io.Discard, "", 0), Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			end := strings.HasSuffix(r.URL.Path, "/revoke-self")
			if end {
				asked <- true
			}
			if does[address] == silent {
				<-r.Context().Done()
				return
			}
			if does[address] == no {
				rw.WriteHeader(403)
				return
			}
			time.Sleep(almost)
			switch {
			case does[address] == broken:
				rw.WriteHeader(502)
			case r.URL.Path == "/token":
				_, _ = io.WriteString(rw, `{"access_token":"a","expires_in":300}`)
			case strings.HasSuffix(r.URL.Path, "/login"):
				_, _ = io.WriteString(rw, `{"auth":{"client_token":"s","metadata":{"vault":"dev","name":"acme"}}}`)
			case end:
				rw.WriteHeader(204)
			default:
				_, _ = io.WriteString(rw, `{"data":{"data":{"text":"{\"auths\":{\"registry.example.com\":{\"username\":\"u\",\"password\":\"p\"}}}"}}}`)
			}
		})}
		mu.Lock()
		servers = append(servers, s)
		mu.Unlock()
		go func() {
			_ = s.Serve(tls.NewListener(l, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}))
		}()
		return newQueued(ours), nil
	})
	time.Sleep(before)
	o = provider.NewKubeletCredentialProvider(k, f).Run(t.Context(), start)
	took = time.Since(start)
	mu.Lock()
	for _, s := range servers {
		_ = s.Close()
	}
	mu.Unlock()
	time.Sleep(time.Minute) // for every goroutine to end
	return took, o, len(asked) > 0
}

// The time, held on a controlled clock: whatever three addresses of each
// service do, and with a slow start, a slow answer and a slow log.
func TestPromisedTime(t *testing.T) {
	t.Parallel()
	const start, request, answer, logged = 1500 * time.Millisecond, 500 * time.Millisecond, time.Second, time.Second
	does := []string{lost, silent, broken, late}
	var roads [][]string
	for _, a := range does {
		for _, b := range does {
			for _, c := range does {
				roads = append(roads, []string{a, b, c})
			}
		}
	}
	longest, ended := time.Duration(0), 0
	for _, identity := range [][]string{{late}, {silent, late}, {silent, silent, late}, {silent, silent, silent}, {broken, silent, late}} {
		for _, store := range roads {
			synctest.Test(t, func(t *testing.T) {
				k := &slowKubelet{request: request, answer: answer}
				took, o, endAsked := timed(t, start, k, identity, store)
				took += logged
				if longest = max(longest, took); took > answerBy {
					t.Errorf("%v %v: %v from start to end, want %v (%s)", identity, store, took, answerBy, o.Line())
				}
				if !k.answered || o.Reason.Kind() == outcome.Refused {
					t.Errorf("%v %v: no answer, though nobody refused (%s)", identity, store, o.Line())
				}
				if o.SignedIn && !endAsked {
					t.Errorf("%v %v: no time was left to end the sign-in (%s)", identity, store, o.Line())
				}
				if o.Ended {
					ended++
				}
			})
		}
	}
	if longest < answerBy-time.Second || ended == 0 {
		t.Errorf("the longest took %v and %d sign-ins were ended: the worst was not reached", longest, ended)
	}
	t.Logf("%d runs, the longest %v", 5*len(roads), longest)
}

// A request is taken only while the calls that decide have their least time.
// One that comes later is refused before anybody is asked: a service that would
// say no must not be reported as down.
func TestLateRequest(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		after  time.Duration
		reason outcome.Reason
	}{
		{23 * time.Second, outcome.RequestRefused}, {0, outcome.IdentityRefused}, {6900 * time.Millisecond, outcome.IdentityRefused},
		{7100 * time.Millisecond, outcome.RequestRefused}, {21 * time.Second, outcome.RequestRefused}, {time.Hour, outcome.RequestRefused},
	} {
		for what, k := range map[string]struct{ before, request time.Duration }{"the request": {0, c.after}, "the settings": {c.after, 0}} {
			synctest.Test(t, func(t *testing.T) {
				kubelet := &slowKubelet{request: k.request}
				took, o, _ := timed(t, k.before, kubelet, []string{no}, []string{late})
				if o.Reason != c.reason || kubelet.answered || (what == "the request" && took > 7*time.Second+time.Millisecond) {
					t.Errorf("%s after %v: %s after %v, want %s", what, c.after, o.Line(), took, c.reason.Name())
				}
			})
		}
	}
}

// An address that takes a request and says nothing costs five seconds, and one
// that is lost two, before the next is asked.
func TestOneCall(t *testing.T) {
	t.Parallel()
	for does, want := range map[string]time.Duration{silent: 5 * time.Second, lost: 2 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			took, o, _ := timed(t, 0, &slowKubelet{}, []string{does, no}, []string{late})
			if took != want || o.Reason != outcome.IdentityRefused || o.Moved != 1 {
				t.Errorf("%s: %s after %v, want a refusal after %v", does, o.Line(), took, want)
			}
		})
	}
}
