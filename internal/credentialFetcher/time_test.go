package credentialFetcher_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/budget"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/config"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/credentialFetcher"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/outcome"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/provider"
	credentialproviderV1 "k8s.io/kubelet/pkg/apis/credentialprovider/v1"
)

// These tests hold the table of package budget on a clock that they control, so
// they do not depend on how busy the machine is. What the built program does on
// a real clock is in cmd/time_test.go.

// slowKubelet hands the request over late and takes the answer slowly.
type slowKubelet struct {
	request, answer time.Duration
	empty           time.Duration // how long it takes an entry without a login, if not as long
	deaf            bool          // both take their time, whatever the limit
	hold            time.Duration // how long the program itself stands still in its first call

	answered time.Time // zero when there was no answer
}

func (k *slowKubelet) ReadRequest(ctx context.Context) (*credentialproviderV1.CredentialProviderRequest, error) {
	late := ctx.Done()
	if k.deaf {
		late = nil
	}
	select {
	case <-time.After(k.request):
		return &credentialproviderV1.CredentialProviderRequest{Image: "registry.example.com/app", ServiceAccountToken: "x.y.z"}, nil
	case <-late:
		return nil, ctx.Err()
	}
}

func (k *slowKubelet) WriteResponse(ctx context.Context, r *credentialproviderV1.CredentialProviderResponse) error {
	late := ctx.Done()
	if k.deaf {
		late = nil
	}
	if deadline, ok := ctx.Deadline(); ctx.Err() != nil || ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	takes := k.answer
	if k.empty != 0 && r.Auth["registry.example.com"].Username == "" {
		takes = k.empty
	}
	select {
	case <-time.After(takes):
		k.answered = time.Now()
		return nil
	case <-late:
		return ctx.Err()
	}
}

// holding makes the program stand still in its first call, where net/http looks
// for a trace in the context: as on a machine that does not run it.
type holding struct {
	context.Context
	hold time.Duration
	held atomic.Bool
}

func (h *holding) Value(key any) any {
	if fmt.Sprintf("%T", key) == "httptrace.clientEventContextKey" && !h.held.Swap(true) {
		time.Sleep(h.hold)
	}
	return h.Context.Value(key)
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
	mute   = "mute"   // it takes the connection and never says a word
	silent = "silent" // it takes the request and never answers
	broken = "broken" // it says 502 at the last moment
	late   = "late"   // it gives the good answer at the last moment
	no     = "no"     // it refuses at once
	lateNo = "lateNo" // it lets the app in and refuses the read, each at the last moment
)

const almost = budget.Call - time.Millisecond

// timed runs one download on a clock that moves only when everybody waits, so
// that what is measured is what the program waits for, exactly. dialed is how
// many connections were tried.
func timed(t *testing.T, before time.Duration, k *slowKubelet, identity, store []string) (took time.Duration, o outcome.Outcome, endAsked bool, dialed int) {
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
	asked, tried := make(chan bool, 99), make(chan bool, 99)
	var mu sync.Mutex
	var servers []*http.Server
	var ends []*queued
	f := credentialFetcher.NewStoreCredentialFetcher(cfg, "test")
	f.SetDial(func(ctx context.Context, _, address string) (net.Conn, error) {
		tried <- true
		if does[address] == lost {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		here, there := net.Pipe()
		ours, theirs := newQueued(here), newQueued(there)
		mu.Lock()
		ends = append(ends, ours, theirs)
		mu.Unlock()
		if does[address] == mute {
			go func() { _, _ = io.Copy(io.Discard, theirs) }()
			return ours, nil
		}
		l := oneConn{make(chan net.Conn, 1)}
		l.c <- theirs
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
			case does[address] == lateNo && r.Method == http.MethodGet:
				rw.WriteHeader(403)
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
		return ours, nil
	})
	time.Sleep(before)
	o = provider.NewKubeletCredentialProvider(k, f).Run(&holding{Context: t.Context(), hold: k.hold}, start)
	took = time.Since(start)
	time.Sleep(time.Second) // a call that was just cut off may still have opened a connection
	mu.Lock()
	for _, s := range servers {
		_ = s.Close()
	}
	for _, c := range ends { // a server closed before it saw its connection leaves it open
		_ = c.Close()
	}
	mu.Unlock()
	time.Sleep(time.Minute) // for every goroutine to end
	return took, o, len(asked) > 0, len(tried)
}

// Whatever three addresses of each service do, begun at the last moment and
// with a kubelet that takes the answer slowly: every phase ends by its limit,
// and an app that nobody refused has its answer.
func TestPromisedTime(t *testing.T) {
	t.Parallel()
	const slowly = budget.Answer - budget.Decide - time.Millisecond
	const quickly = budget.Own - time.Millisecond // an entry without a login holds no longer
	does := []string{lost, silent, broken, late}
	var roads [][]string
	for _, a := range does {
		for _, b := range does {
			for _, c := range does {
				roads = append(roads, []string{a, b, c})
			}
		}
	}
	var lastAnswer, longest time.Duration
	ended := 0
	for _, identity := range [][]string{{late}, {silent, late}, {silent, silent, late}, {silent, silent, silent}, {broken, silent, late}} {
		for _, store := range roads {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				k := &slowKubelet{request: budget.Begin / 2, answer: slowly, empty: quickly}
				took, o, endAsked, _ := timed(t, budget.Begin-budget.Begin/2-time.Millisecond, k, identity, store)
				if k.answered.IsZero() || o.Reason.Kind() == outcome.Refused {
					t.Fatalf("%v %v: no answer, though nobody refused (%s)", identity, store, o.Line())
				}
				answer := k.answered.Sub(start)
				lastAnswer, longest = max(lastAnswer, answer), max(longest, took)
				if answer > budget.Answer || took > budget.End {
					t.Errorf("%v %v: the answer after %v and the end after %v, want %v and %v (%s)", identity, store, answer, took, budget.Answer, budget.End, o.Line())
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
	if lastAnswer != budget.Decide+quickly || longest != lastAnswer+budget.Call || ended == 0 {
		t.Errorf("the last answer after %v, the longest run %v, %d sign-ins ended: the worst was not reached", lastAnswer, longest, ended)
	}
	t.Logf("%d runs, the last answer after %v, the longest %v", 5*len(roads), lastAnswer, longest)
}

// A run is taken on only while the calls that decide have their least time, and
// that is judged where they begin: also when the request itself came in time.
// One that begins later is refused, and nobody is asked.
func TestBegin(t *testing.T) {
	t.Parallel()
	const bit = time.Nanosecond
	for _, c := range []struct {
		what            string
		before, request time.Duration
		deaf, taken     bool
	}{
		{"at once", 0, 0, false, true},
		{"the request just before", 0, budget.Begin - bit, false, true},
		{"the settings just before", budget.Begin - bit, 0, false, true},
		{"begun at the limit", 0, budget.Begin, true, true},
		{"read before, begun just after", 0, budget.Begin + bit, true, false},
		{"the settings just after", budget.Begin + bit, 0, true, false},
		{"the request just after", 0, budget.Begin + bit, false, false},
		{"both together", budget.Begin / 2, budget.Begin/2 + bit, false, false},
		{"the request an hour after", 0, time.Hour, false, false},
		{"the settings an hour after", time.Hour, 0, false, false},
	} {
		synctest.Test(t, func(t *testing.T) {
			k := &slowKubelet{request: c.request, deaf: c.deaf}
			took, o, _, dialed := timed(t, c.before, k, []string{no}, []string{late})
			want := outcome.RequestRefused
			if c.taken {
				want = outcome.IdentityRefused
			}
			if o.Reason != want || !k.answered.IsZero() || dialed > 0 != c.taken {
				t.Errorf("%s: %s after %v and %d connections, want %s", c.what, o.Line(), took, dialed, want.Name())
			}
			if !c.deaf && took > max(c.before, budget.Begin) {
				t.Errorf("%s: it waited %v", c.what, took)
			}
		})
	}
}

// "Down" is said only when the services had their time. When the program itself
// used up more than its own part of it, the run fails instead.
func TestOwnTime(t *testing.T) {
	t.Parallel()
	for hold, want := range map[time.Duration]outcome.Reason{
		0:                                outcome.IdentityUnreachable,
		budget.Call + budget.Own - 1:     outcome.IdentityUnreachable,
		budget.Call + budget.Own:         outcome.OutOfTime,
		budget.Decide - budget.Begin + 1: outcome.OutOfTime,
	} {
		synctest.Test(t, func(t *testing.T) {
			k := &slowKubelet{hold: hold}
			took, o, _, _ := timed(t, 0, k, []string{silent}, []string{late})
			if o.Reason != want || k.answered.IsZero() != (want == outcome.OutOfTime) {
				t.Errorf("held for %v: %s after %v, want %s", hold, o.Line(), took, want.Name())
			}
		})
	}
}

// A service that says no at the last moment of the last call is heard, however
// late the run began: it is never reported as down for want of time.
func TestLateNo(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		k := &slowKubelet{request: budget.Begin, deaf: true}
		took, o, endAsked, _ := timed(t, 0, k, []string{late}, []string{lateNo})
		if o.Reason != outcome.StoreRefused || !k.answered.IsZero() || !endAsked {
			t.Errorf("%s after %v, want a refusal", o.Line(), took)
		}
		if decided := budget.Begin + 3*almost; decided > budget.Decide-time.Second {
			t.Errorf("decided after %v, less than a second before %v", decided, budget.Decide)
		}
	})
}

// A kubelet that does not take the answer costs the run and nothing more: the
// sign-in is ended all the same.
func TestAnswerNotTaken(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		took, o, _, _ := timed(t, 0, &slowKubelet{answer: time.Hour}, []string{late}, []string{late})
		if o.Reason != outcome.AnswerUnsent || !o.Ended || took != budget.Answer+almost {
			t.Errorf("%s after %v, want an answer unsent after %v", o.Line(), took, budget.Answer+almost)
		}
	})
}

// The end of the sign-in is cut off by its limit, also when what was before it
// ran late.
func TestLateEnd(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		k := &slowKubelet{answer: budget.End - time.Second - 3*almost, deaf: true}
		took, o, endAsked, _ := timed(t, 0, k, []string{late}, []string{late})
		if took != budget.End || !endAsked || o.Ended {
			t.Errorf("%s after %v, want the end cut off at %v", o.Line(), took, budget.End)
		}
	})
}

// An address that takes a request and says nothing costs a call, and one that
// is lost, or mute, a connection, before the next is asked.
func TestOneCall(t *testing.T) {
	t.Parallel()
	for does, want := range map[string]time.Duration{silent: budget.Call, lost: budget.Connect, mute: budget.Connect} {
		synctest.Test(t, func(t *testing.T) {
			took, o, _, _ := timed(t, 0, &slowKubelet{}, []string{does, no}, []string{late})
			if took != want || o.Reason != outcome.IdentityRefused || o.Moved != 1 {
				t.Errorf("%s: %s after %v, want a refusal after %v", does, o.Line(), took, want)
			}
		})
	}
}
