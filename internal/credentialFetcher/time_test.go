package credentialFetcher_test

import (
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

// promised is what the README says: from the program's start to its end.
const promised = 30 * time.Second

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
		return ours, nil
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

// The promise, held on a controlled clock: whatever three addresses of each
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
				if longest = max(longest, took); took > promised {
					t.Errorf("%v %v: %v from start to end, promised %v (%s)", identity, store, took, promised, o.Line())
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
	if longest < promised-2*time.Second || ended == 0 {
		t.Errorf("the longest took %v and %d sign-ins were ended: the worst was not reached", longest, ended)
	}
	t.Logf("%d runs, the longest %v", 5*len(roads), longest)
}

// A request that never comes does not hold the program either.
func TestNoRequestInTime(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		k := &slowKubelet{request: time.Hour}
		if took, o, _ := timed(t, 0, k, []string{late}, []string{late}); took > promised || o.Reason != outcome.RequestRefused || k.answered {
			t.Errorf("%v, %s", took, o.Line())
		}
	})
}
