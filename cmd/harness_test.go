package cmd_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	credentialproviderV1 "k8s.io/kubelet/pkg/apis/credentialprovider/v1"
)

// The tests run the program as the kubelet does, as a process of its own,
// against two services made here. Every login, token and certificate is drawn
// when a test runs.

var binary string

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "provider-")
		if err != nil {
			log.Print(err)
			return 1
		}
		defer func() { _ = os.RemoveAll(dir) }()
		if binary = os.Getenv("TEST_BINARY"); binary == "" {
			binary = filepath.Join(dir, "provider")
			build := exec.Command("go", "build", "-o", binary, "..")
			build.Env = append(os.Environ(), "CGO_ENABLED=0")
			if out, err := build.CombinedOutput(); err != nil {
				log.Printf("%v\n%s", err, out)
				return 1
			}
		}
		return m.Run()
	}())
}

const (
	identityName = "sign-in.example.com" // neither name can be looked up: the program must go by the addresses
	storeName    = "store.example.com"
	registry     = "registry.example.com"
	imageName    = registry + "/team/app"
)

// canary returns a value that is in no output unless it leaked. Its first two
// letters let holdsNoSecret find one that this run did not keep.
func canary() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "cn" + hex.EncodeToString(b)
}

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newAuthority(t *testing.T) *authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "throwaway"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &authority{cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (a *authority) server(t *testing.T, name string, ends time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{name}, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: ends}
	der, err := x509.CreateCertificate(rand.Reader, tpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type request struct {
	service, method, path, body string
	header                      http.Header
}

// world is one run's surroundings: the two services, the settings file and
// the machine's log.
type world struct {
	t        *testing.T
	dir      string
	ca       *authority
	settings map[string]any
	log      *net.UnixConn

	// The secrets of a good run.
	clusterToken, appToken, storeToken, user, password string
	document                                           string            // the login's text
	metadata                                           map[string]string // what the store's sign-in names

	// Handlers that take a good answer's place.
	onTrade, onSignIn, onRead, onEnd http.HandlerFunc

	identity, store *httptest.Server

	mu       sync.Mutex
	requests []request
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, dir: t.TempDir(), ca: newAuthority(t), appToken: canary(), storeToken: canary(), user: canary(), password: canary(),
		metadata: map[string]string{"role": "a-role", "vault": "dev", "name": "acme"}}
	w.clusterToken = clusterToken(time.Now())
	w.document = `{"auths":{"` + registry + `":{"username":"` + w.user + `","password":"` + w.password + `"},"other.example.com":{"username":"` + canary() + `","password":"` + canary() + `"}}}`
	w.identity = w.serve("identity", w.ca.server(t, identityName, time.Now().Add(time.Hour)), http.HandlerFunc(w.identityService))
	w.store = w.serve("store", w.ca.server(t, storeName, time.Now().Add(time.Hour)), http.HandlerFunc(w.storeService))
	w.settings = map[string]any{
		"identity": map[string]any{"connect_to": []string{w.identity.Listener.Addr().String()}, "token_endpoint": "https://" + identityName + "/realms/example/token"},
		"store": map[string]any{"connect_to": []string{w.store.Listener.Addr().String()}, "url": "https://" + storeName, "namespace": "a-customer",
			"sign_in_mount": "a-door", "sign_in_role": "a-role", "logins_mount": "logins", "logins_field": "text"},
		"ca_file": w.write("ca.pem", w.ca.pem), "log_socket": filepath.Join(w.dir, "log"),
	}
	var err error
	if w.log, err = net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(w.dir, "log"), Net: "unixgram"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.log.Close() })
	return w
}

// clusterToken is a token as the kubelet hands one over, but for its signature.
func clusterToken(issued time.Time) string {
	claims, _ := json.Marshal(map[string]any{"iat": issued.Unix(), "sub": canary()})
	return "e30." + base64.RawURLEncoding.EncodeToString(claims) + "." + canary()
}

func (w *world) write(name string, data []byte) string {
	w.t.Helper()
	p := filepath.Join(w.dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		w.t.Fatal(err)
	}
	return p
}

func (w *world) serve(service string, cert tls.Certificate, h http.Handler) *httptest.Server {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		w.mu.Lock()
		w.requests = append(w.requests, request{service, r.Method, r.URL.Path, string(body), r.Header.Clone()})
		w.mu.Unlock()
		rw.Header().Set("X-Debug", w.password)
		h.ServeHTTP(rw, r)
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.EnableHTTP2 = true
	s.StartTLS()
	w.t.Cleanup(s.Close)
	return s
}

// roads sets the addresses of a service, in the order to try them.
func (w *world) roads(service string, addresses ...string) {
	w.settings[service].(map[string]any)["connect_to"] = addresses
}

// another is one more address of a service, as good as the first but for h,
// which takes the calls whose path ends in one of the paths. What it is asked
// is kept under label.
func (w *world) another(service, label string, h http.HandlerFunc, paths ...string) string {
	w.t.Helper()
	name, good := identityName, w.identityService
	if service == "store" {
		name, good = storeName, w.storeService
	}
	return w.serve(label, w.ca.server(w.t, name, time.Now().Add(time.Hour)), http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		for _, p := range paths {
			if strings.HasSuffix(r.URL.Path, p) {
				h(rw, r)
				return
			}
		}
		good(rw, r)
	})).Listener.Addr().String()
}

// dead is an address where nobody listens.
func dead(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// lost is an address that does not answer at all, as a machine that is
// switched off: its queue is full, so the kernel drops every further packet.
func lost(t *testing.T) string {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := errors.Join(syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}), syscall.Listen(fd, 0)); err != nil {
		t.Fatal(err)
	}
	name, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatal(err)
	}
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(name.(*syscall.SockaddrInet4).Port))
	for range 8 {
		c, err := net.DialTimeout("tcp", address, 300*time.Millisecond)
		if err != nil {
			return address
		}
		t.Cleanup(func() { _ = c.Close() })
	}
	t.Fatal("the address still answers")
	return ""
}

// mute is an address that takes a connection and never says a word.
func mute(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l.Addr().String()
}

func (w *world) identityService(rw http.ResponseWriter, r *http.Request) {
	form, _ := url.ParseQuery(mustRead(r))
	switch {
	case w.onTrade != nil:
		w.onTrade(rw, r)
	case r.Host == identityName && r.URL.Path == "/realms/example/token" && form.Get("client_assertion") == w.clusterToken:
		answer(200, `{"access_token":"`+w.appToken+`","expires_in":300}`)(rw, r)
	default:
		answer(500, "not what a good run asks")(rw, r)
	}
}

func (w *world) storeService(rw http.ResponseWriter, r *http.Request) {
	body := mustRead(r)
	var in struct{ Role, JWT string }
	_ = json.Unmarshal([]byte(body), &in)
	good := r.Host == storeName && r.Header.Get("X-Vault-Namespace") == "a-customer"
	signedIn := good && r.Header.Get("X-Vault-Token") == w.storeToken
	switch {
	case r.URL.Path == "/v1/auth/a-door/login" && w.onSignIn != nil:
		w.onSignIn(rw, r)
	case r.URL.Path == "/v1/auth/a-door/login" && good && r.Method == "POST" && in.Role == "a-role" && in.JWT == w.appToken:
		m, _ := json.Marshal(w.metadata)
		answer(200, `{"auth":{"client_token":"`+w.storeToken+`","metadata":`+string(m)+`}}`)(rw, r)
	case strings.HasPrefix(r.URL.Path, "/v1/logins/") && w.onRead != nil:
		w.onRead(rw, r)
	case r.URL.Path == "/v1/logins/data/dev/acme" && signedIn && r.Method == "GET":
		d, _ := json.Marshal(map[string]any{"data": map[string]any{"data": map[string]any{"text": w.document}, "metadata": map[string]any{"version": 1}}})
		answer(200, string(d))(rw, r)
	case r.URL.Path == "/v1/auth/token/revoke-self" && w.onEnd != nil:
		w.onEnd(rw, r)
	case r.URL.Path == "/v1/auth/token/revoke-self" && signedIn && r.Method == "POST":
		rw.WriteHeader(204)
	default:
		answer(500, "not what a good run asks")(rw, r)
	}
}

func mustRead(r *http.Request) string {
	b, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(b))
	return string(b)
}

func answer(status int, body string) http.HandlerFunc {
	return func(rw http.ResponseWriter, _ *http.Request) {
		rw.WriteHeader(status)
		_, _ = io.WriteString(rw, body)
	}
}

// silent says nothing until the program goes away.
func silent(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

// cut breaks the connection in the middle of an answer.
func cut(rw http.ResponseWriter, _ *http.Request) {
	rw.Header().Set("Content-Length", "1000")
	rw.WriteHeader(200)
	_, _ = io.WriteString(rw, `{"access_token":"`)
	rw.(http.Flusher).Flush()
	time.Sleep(200 * time.Millisecond)
	panic(http.ErrAbortHandler)
}

// brokenOff sends a text whole, then breaks the connection where more was
// promised; heldOpen sends it, then nothing more.
func brokenOff(status int, body string) http.HandlerFunc {
	return func(rw http.ResponseWriter, _ *http.Request) {
		promiseMore(rw, status, body)
		panic(http.ErrAbortHandler)
	}
}

func heldOpen(status int, body string) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) { promiseMore(rw, status, body); silent(rw, r) }
}

func promiseMore(rw http.ResponseWriter, status int, body string) {
	rw.Header().Set("Content-Length", "1000")
	rw.WriteHeader(status)
	_, _ = io.WriteString(rw, body)
	rw.(http.Flusher).Flush()
}

// asked lists the paths the store was asked for, without /v1/.
func (w *world) asked(service string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var paths []string
	for _, r := range w.requests {
		if r.service == service {
			paths = append(paths, r.method+" "+strings.TrimPrefix(r.path, "/v1/"))
		}
	}
	return paths
}

// result is what a run left behind.
type result struct {
	code           int
	stdout, stderr string
	logged         []string // the lines in the machine's log, without their heads
	took           time.Duration
	answered       time.Duration // when the first of the answer came; 0 when none did
}

// stamped is a kubelet's end of standard output, with the time of the first byte.
type stamped struct {
	got   []byte
	first time.Time
}

func (s *stamped) Write(b []byte) (int, error) {
	if s.first.IsZero() {
		s.first = time.Now()
	}
	s.got = append(s.got, b...)
	return len(b), nil
}

// line is the run's line: the log's, or standard error's when the log has none.
func (r result) line() string {
	if len(r.logged) > 0 {
		return r.logged[0]
	}
	return strings.TrimSpace(r.stderr)
}

func (r result) field(name string) string {
	for _, f := range strings.Fields(r.line()) {
		if k, v, _ := strings.Cut(f, "="); k == name {
			return v
		}
	}
	return ""
}

// entries are the answer's logins, by registry.
func (r result) entries(t *testing.T) map[string]credentialproviderV1.AuthConfig {
	t.Helper()
	var a credentialproviderV1.CredentialProviderResponse
	if err := json.Unmarshal([]byte(r.stdout), &a); err != nil {
		t.Fatalf("no answer on standard output (code %d, %q)", r.code, r.line())
	}
	if a.APIVersion != "credentialprovider.kubelet.k8s.io/v1" || a.Kind != "CredentialProviderResponse" || a.CacheKeyType != "Image" || a.CacheDuration == nil || a.CacheDuration.Duration != 0 {
		t.Errorf("the answer is not one to be used once: %s %s %s %v", a.APIVersion, a.Kind, a.CacheKeyType, a.CacheDuration)
	}
	return a.Auth
}

func requestFor(image, token string) string {
	r, _ := json.Marshal(map[string]string{"apiVersion": "credentialprovider.kubelet.k8s.io/v1", "kind": "CredentialProviderRequest", "image": image, "serviceAccountToken": token})
	return string(r)
}

func (w *world) settingsFile() string {
	s, _ := json.Marshal(w.settings)
	return w.write("settings.json", s)
}

func (w *world) run(image string, env ...string) result {
	w.t.Helper()
	return w.runWith(requestFor(image, w.clusterToken), env, "--config", w.settingsFile())
}

// runWith runs the program and holds what is true of every run: it ends in
// time, writes one line, and leaves nothing it was given in its line, in its
// standard error or in a file. On standard output is the login or nothing of
// it.
func (w *world) runWith(stdin string, env []string, args ...string) result {
	w.t.Helper()
	cwd := w.t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, binary, args...)
	var stdout stamped
	var stderr bytes.Buffer
	c.Stdin, c.Stdout, c.Stderr, c.Dir, c.Env = strings.NewReader(stdin), &stdout, &stderr, cwd, append([]string{}, env...)
	start := time.Now()
	err := c.Run()
	r := result{took: time.Since(start), stdout: string(stdout.got), stderr: stderr.String()}
	if !stdout.first.IsZero() {
		r.answered = stdout.first.Sub(start)
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		r.code = exit.ExitCode()
	} else if err != nil {
		w.t.Fatal(err)
	}
	buf := make([]byte, 65536)
	for {
		_ = w.log.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, err := w.log.Read(buf)
		if err != nil {
			break
		}
		_, line, ok := strings.Cut(string(buf[:n]), "]: ")
		if !ok || !strings.HasPrefix(string(buf[:n]), "<") {
			w.t.Errorf("a line the machine's log cannot read: %d bytes", n)
		}
		r.logged = append(r.logged, line)
	}
	if len(r.logged) > 1 || strings.Count(r.stderr, "\n") > 1 {
		w.t.Errorf("%d lines in the log and %d in standard error, want one", len(r.logged), strings.Count(r.stderr, "\n"))
	}
	for name, text := range map[string]string{"the machine's log": strings.Join(r.logged, "\n"), "standard error": r.stderr} {
		w.holdsNoSecret(name, text)
	}
	if r.field("outcome") != "served" {
		w.holdsNoSecret("standard output", r.stdout)
	}
	if left, _ := os.ReadDir(cwd); len(left) != 0 {
		w.t.Errorf("the program left %d files in its folder", len(left))
	}
	return r
}

// holdsNoSecret looks for this run's tokens and login, plain, in base64 and in
// pieces, and for any other value drawn by canary.
func (w *world) holdsNoSecret(where, text string) {
	w.t.Helper()
	parts := []string{w.clusterToken, w.appToken, w.storeToken, w.user, w.password}
	for _, s := range parts {
		b := base64.StdEncoding.EncodeToString([]byte(s))
		if strings.Contains(text, s) || strings.Contains(text, b[:len(b)-4]) || strings.Contains(text, s[:12]) {
			w.t.Errorf("a secret is in %s", where)
			return
		}
	}
	if i := strings.Index(text, "cn"); i >= 0 && len(text) > i+34 {
		if _, err := hex.DecodeString(text[i+2 : i+34]); err == nil {
			w.t.Errorf("a drawn value is in %s", where)
		}
	}
}
