package cmd_test

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/budget"
)

// One download: the four calls, the one entry, and nothing kept.
func TestOneDownload(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	r := w.run(imageName)
	if r.code != 0 || r.field("outcome") != "served" || r.field("sign_in_ended") != "true" || r.stderr != "" || len(r.logged) != 1 {
		t.Fatalf("code %d, %q, standard error %d bytes", r.code, r.line(), len(r.stderr))
	}
	entries := r.entries(t)
	if e := entries[registry]; len(entries) != 1 || e.Username != w.user || e.Password != w.password {
		t.Errorf("%d entries, or not the login: only this image's registry may be in the answer", len(entries))
	}
	if got, want := w.asked("store"), []string{"POST auth/a-door/login", "GET logins/data/dev/acme", "POST auth/token/revoke-self"}; !slices.Equal(got, want) {
		t.Errorf("the store was asked for %q, want %q", got, want)
	}
	if len(w.asked("identity")) != 1 {
		t.Errorf("the identity service was asked %d times", len(w.asked("identity")))
	}
	for _, q := range w.requests { // each secret goes where it must and nowhere else
		all := q.body
		for _, v := range q.header {
			all += strings.Join(v, " ")
		}
		if strings.Contains(all, w.clusterToken) != (q.service == "identity") || strings.Contains(all, w.appToken) != strings.HasSuffix(q.path, "/login") ||
			strings.Contains(all, w.storeToken) != (q.service == "store" && !strings.HasSuffix(q.path, "/login")) {
			t.Errorf("%s %s has a token it must not have, or lacks its own", q.service, q.path)
		}
	}
}

// Every answer the two services can give at the three calls that decide, and
// what the kubelet is told: an entry without a login when nobody refused, a
// failure when somebody did.
func TestDownIsNotRefused(t *testing.T) {
	t.Parallel()
	redirect := func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, "https://"+storeName+"/v1/elsewhere", http.StatusTemporaryRedirect)
	}
	trade := func(h http.HandlerFunc) func(*world) { return func(w *world) { w.onTrade = h } }
	signIn := func(h http.HandlerFunc) func(*world) { return func(w *world) { w.onSignIn = h } }
	read := func(h http.HandlerFunc) func(*world) { return func(w *world) { w.onRead = h } }
	document := func(d string) func(*world) { return func(w *world) { w.document = d } }
	gone := func(service string) func(*world) { // nobody listens there any more
		return func(w *world) {
			if service == "identity" {
				w.identity.Close()
			} else {
				w.store.Close()
			}
		}
	}
	otherCert := func(section, name string, ours bool, ends time.Duration) func(*world) {
		return func(w *world) {
			ca := w.ca
			if !ours {
				ca = newAuthority(t)
			}
			s := w.serve(section, ca.server(t, name, time.Now().Add(ends)), http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if section == "identity" {
					w.identityService(rw, r)
				} else {
					w.storeService(rw, r)
				}
			}))
			w.roads(section, s.Listener.Addr().String())
		}
	}
	plain := func(section string) func(*world) { // answers, without TLS
		return func(w *world) {
			s := httptest.NewServer(answer(200, "{}"))
			t.Cleanup(s.Close)
			w.roads(section, s.Listener.Addr().String())
		}
	}
	const noKeys = `{"errors":["error configuring token validator: keyset configuration error: Get \"https://sign-in.example.com/realms/example/.well-known/openid-configuration\": EOF"]}`
	const noNewKey = `{"errors":["error validating token: error verifying token signature: fetching keys oidc: get keys failed Get \"https://sign-in.example.com/certs\": EOF"]}`
	const down, refused = true, false
	for _, c := range []struct {
		name   string
		set    func(*world)
		down   bool
		reason string
	}{
		{"trade: nobody listens", gone("identity"), down, "identity_unreachable"},
		{"trade: no answer", trade(silent), down, "identity_unreachable"},
		{"trade: a certificate of another authority", otherCert("identity", identityName, false, time.Hour), down, "identity_untrusted"},
		{"trade: a certificate for another name", otherCert("identity", "other.example.com", true, time.Hour), down, "identity_untrusted"},
		{"trade: a certificate that has ended", otherCert("identity", identityName, true, -time.Hour), down, "identity_untrusted"},
		{"trade: no TLS", plain("identity"), down, "identity_unreachable"},
		{"trade: a redirect", trade(redirect), down, "identity_error"},
		{"trade: 408", trade(answer(408, "")), down, "identity_error"},
		{"trade: too many requests", trade(answer(429, `{"error":"slow_down"}`)), down, "identity_error"},
		{"trade: 500", trade(answer(500, `{"error":"unknown_error"}`)), down, "identity_error"},
		{"trade: 502 of a proxy", trade(answer(502, "<html>")), down, "identity_error"},
		{"trade: 503", trade(answer(503, "")), down, "identity_error"},
		{"trade: 400 that speaks of the service", trade(answer(400, `{"error":"temporarily_unavailable"}`)), down, "identity_error"},
		{"trade: 400 that says server_error", trade(answer(400, `{"error":"server_error"}`)), down, "identity_error"},
		{"trade: 200, not JSON", trade(answer(200, "<html>")), down, "identity_unreadable"},
		{"trade: 200, no token", trade(answer(200, `{"expires_in":300}`)), down, "identity_unreadable"},
		{"trade: 200, cut off", trade(cut), down, "identity_unreadable"},
		{"trade: 201", trade(answer(201, "{}")), down, "identity_error"},
		{"trade: 400 that speaks of the service, then broken off", trade(brokenOff(400, `{"error":"server_error"}`)), down, "identity_error"},
		{"trade: 400 that speaks of the service, then held open", trade(heldOpen(400, `{"error":"temporarily_unavailable"}`)), down, "identity_error"},
		{"trade: 400 that speaks of the app, then broken off", trade(brokenOff(400, `{"error":"invalid_grant"}`)), refused, "identity_refused"},
		{"trade: 400", trade(answer(400, `{"error":"invalid_grant"}`)), refused, "identity_refused"},
		{"trade: 401", trade(answer(401, `{"error":"invalid_client","error_description":"x"}`)), refused, "identity_refused"},
		{"trade: 403 of a proxy", trade(answer(403, "<html>")), refused, "identity_refused"},
		{"trade: 404, no such customer", trade(answer(404, `{"error":"Realm does not exist"}`)), refused, "identity_refused"},
		{"trade: 401 that says temporarily_unavailable", trade(answer(401, `{"error":"temporarily_unavailable"}`)), refused, "identity_refused"},
		{"trade: 401 that says server_error", trade(answer(401, `{"error":"server_error"}`)), refused, "identity_refused"},
		{"trade: 403 that says temporarily_unavailable", trade(answer(403, `{"error":"temporarily_unavailable"}`)), refused, "identity_refused"},
		{"trade: 403 that says server_error", trade(answer(403, `{"error":"server_error"}`)), refused, "identity_refused"},
		{"trade: 404 that says temporarily_unavailable", trade(answer(404, `{"error":"temporarily_unavailable"}`)), refused, "identity_refused"},
		{"trade: 404 that says server_error", trade(answer(404, `{"error":"server_error"}`)), refused, "identity_refused"},

		{"sign-in: nobody listens", gone("store"), down, "store_unreachable"},
		{"sign-in: no answer", signIn(silent), down, "store_unreachable"},
		{"sign-in: a certificate of another authority", otherCert("store", storeName, false, time.Hour), down, "store_untrusted"},
		{"sign-in: a certificate for another name", otherCert("store", identityName, true, time.Hour), down, "store_untrusted"},
		{"sign-in: no TLS", plain("store"), down, "store_unreachable"},
		{"sign-in: a redirect, as a standby gives", signIn(redirect), down, "store_error"},
		{"sign-in: 412", signIn(answer(412, "")), down, "store_error"},
		{"sign-in: too many requests", signIn(answer(429, `{"errors":["request path \"auth\": rate limit quota exceeded"]}`)), down, "store_error"},
		{"sign-in: 500", signIn(answer(500, `{"errors":["internal error"]}`)), down, "store_error"},
		{"sign-in: 502 of a proxy", signIn(answer(502, "")), down, "store_error"},
		{"sign-in: sealed", signIn(answer(503, `{"errors":["Vault is sealed"]}`)), down, "store_error"},
		{"sign-in: 200, not JSON", signIn(answer(200, "<html>")), down, "store_unreadable"},
		{"sign-in: 200, no sign-in", signIn(answer(200, `{"auth":null}`)), down, "store_unreadable"},
		{"sign-in: 200, a token no header can hold", signIn(answer(200, `{"auth":{"client_token":"a\r\nb"}}`)), down, "store_unreadable"},
		{"sign-in: 200, cut off", signIn(cut), down, "store_unreadable"},
		{"sign-in: 400, the store has no keys to check with", signIn(answer(400, noKeys)), down, "store_cannot_check"},
		{"sign-in: 400, the store has not the new key", signIn(answer(400, noNewKey)), down, "store_cannot_check"},
		{"sign-in: 400, another key's signature", signIn(answer(400, `{"errors":["error validating token: error verifying token signature: failed to verify id token signature"]}`)), refused, "store_refused"},
		{"sign-in: 400", signIn(answer(400, `{"errors":["error validating claims: claim \"customer\" does not match any associated bound claim values"]}`)), refused, "store_refused"},
		{"sign-in: 403", signIn(answer(403, `{"errors":["permission denied"]}`)), refused, "store_refused"},
		{"sign-in: 404", signIn(answer(404, `{"errors":[]}`)), refused, "store_refused"},
		{"sign-in: 401 with the words for no keys", signIn(answer(401, noKeys)), refused, "store_refused"},
		{"sign-in: 401 with the words for no new key", signIn(answer(401, noNewKey)), refused, "store_refused"},
		{"sign-in: 403 with the words for no keys", signIn(answer(403, noKeys)), refused, "store_refused"},
		{"sign-in: 403 with the words for no new key", signIn(answer(403, noNewKey)), refused, "store_refused"},
		{"sign-in: 404 with the words for no keys", signIn(answer(404, noKeys)), refused, "store_refused"},
		{"sign-in: 404 with the words for no new key", signIn(answer(404, noNewKey)), refused, "store_refused"},

		{"read: no answer", read(silent), down, "store_unreachable"},
		{"read: a redirect", read(redirect), down, "store_error"},
		{"read: too many requests", read(answer(429, "")), down, "store_error"},
		{"read: 500", read(answer(500, "")), down, "store_error"},
		{"read: sealed since", read(answer(503, `{"errors":["Vault is sealed"]}`)), down, "store_error"},
		{"read: 200, not JSON", read(answer(200, "<html>")), down, "store_unreadable"},
		{"read: 200, no data", read(answer(200, "{}")), down, "store_unreadable"},
		{"read: 200, cut off", read(cut), down, "store_unreadable"},
		{"read: 400", read(answer(400, "")), refused, "store_refused"},
		{"read: 403, the right is gone", read(answer(403, `{"errors":["permission denied"]}`)), refused, "store_refused"},
		{"read: no such login", read(answer(404, `{"errors":[]}`)), refused, "login_not_there"},
		{"read: a deleted login", read(answer(404, `{"data":{"data":null,"metadata":{"deletion_time":"2026-01-01T00:00:00Z"}}}`)), refused, "login_not_there"},
		{"read: the field is not there", read(answer(200, `{"data":{"data":{"other":"x"}}}`)), refused, "login_unusable"},
		{"read: the field is no text", read(answer(200, `{"data":{"data":{"text":{"auths":{}}}}}`)), refused, "login_unusable"},
		{"login: not JSON", document("user:password"), refused, "login_unusable"},
		{"login: no auths", document("{}"), refused, "login_unusable"},
		{"login: no password", document(`{"auths":{"` + registry + `":{"username":"u"}}}`), refused, "login_unusable"},
		{"login: auth is no base64", document(`{"auths":{"` + registry + `":{"auth":"***"}}}`), refused, "login_unusable"},
		{"login: another registry's", document(`{"auths":{"other.example.com":{"username":"u","password":"p"}}}`), refused, "login_for_another_registry"},
		{"login: a longer name that ends the same", document(`{"auths":{"evil` + registry + `":{"username":"u","password":"p"}}}`), refused, "login_for_another_registry"},
		{"login: a pattern", document(`{"auths":{"*.example.com":{"username":"u","password":"p"}}}`), refused, "login_for_another_registry"},
		{"login: the registry on another port", document(`{"auths":{"` + registry + `:5000":{"username":"u","password":"p"}}}`), refused, "login_for_another_registry"},
		{"login: another path", document(`{"auths":{"` + registry + `/teams":{"username":"u","password":"p"}}}`), refused, "login_for_another_registry"},
		{"login: a path that stops inside a name", document(`{"auths":{"` + registry + `/tea":{"username":"u","password":"p"}}}`), refused, "login_for_another_registry"},
		{"names no login", func(w *world) { w.metadata = map[string]string{"vault": "-", "name": "-"} }, refused, "no_login_named"},
		{"names nothing", func(w *world) { w.metadata = nil }, refused, "no_login_named"},
		{"names a path", func(w *world) { w.metadata = map[string]string{"vault": "..", "name": "secrets/data/dev/db"} }, refused, "no_login_named"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			c.set(w)
			r := w.run(imageName)
			if r.field("outcome") != c.reason {
				t.Errorf("the line says %q, want %s", r.line(), c.reason)
			}
			if r.took > budget.Decide {
				t.Errorf("it took %v: at most three calls can be without an answer", r.took)
			}
			if c.down {
				if r.code != 0 {
					t.Fatalf("a failure (%q), though nobody refused", r.line())
				}
				entries := r.entries(t)
				if e, ok := entries[registry]; !ok || len(entries) != 1 || e.Username != "" || e.Password != "" {
					t.Errorf("not one entry without a login: %d entries", len(entries))
				}
			} else if r.code == 0 || r.stdout != "" {
				t.Errorf("code %d and %d bytes of an answer, though somebody refused", r.code, len(r.stdout))
			} else if !strings.Contains(r.stderr, c.reason) {
				t.Error("the kubelet is not told the reason")
			}
			signedIn := strings.HasPrefix(c.name, "read") || strings.HasPrefix(c.name, "login") || strings.HasPrefix(c.name, "names")
			if ended := slices.Contains(w.asked("store"), "POST auth/token/revoke-self"); ended != signedIn {
				t.Errorf("signed in: %v; that sign-in ended: %v", signedIn, ended)
			}
			if (r.field("sign_in_ended") == "true") != signedIn {
				t.Errorf("the line says %q of the sign-in's end", r.field("sign_in_ended"))
			}
		})
	}
}

// A sign-in that could not be ended does not cost the app its image: it ends
// by itself. The line says so.
func TestSignInNotEnded(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.onEnd = answer(503, "")
	if r := w.run(imageName); r.code != 0 || r.field("outcome") != "served" || r.field("sign_in_ended") != "false" {
		t.Errorf("code %d, %q", r.code, r.line())
	}
}

// A refusal of an old cluster token shows the token's age.
func TestOldClusterToken(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.clusterToken = clusterToken(time.Now().Add(-20 * time.Minute))
	w.onTrade = answer(401, `{"error":"invalid_client"}`)
	if r := w.run(imageName); r.code != 1 || r.field("outcome") != "identity_refused" || !strings.HasPrefix(r.field("token_age_s"), "120") {
		t.Errorf("code %d, %q", r.code, r.line())
	}
}

// What a login document may look like, and which entry an image gets.
func TestWhichEntry(t *testing.T) {
	t.Parallel()
	user, password, other := canary(), canary(), `{"username":"`+canary()+`","password":"`+canary()+`"}`
	two := `{"username":"` + user + `","password":"` + password + `"}`
	one := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
	for name, c := range map[string]struct{ image, auths, answer string }{
		"auth in one":               {imageName, `"registry.example.com":{"auth":"` + one + `"}`, registry},
		"auth without its padding":  {imageName, `"registry.example.com":{"auth":"` + strings.TrimRight(one, "=") + `"}`, registry},
		"auth goes before the two":  {imageName, `"registry.example.com":{"auth":"` + one + `","username":"x","password":"y"}`, registry},
		"with https":                {imageName, `"https://registry.example.com":` + two, registry},
		"with a version":            {imageName, `"https://registry.example.com/v2/":` + two, registry},
		"capitals":                  {imageName, `"Registry.Example.COM":` + two, registry},
		"a path that leads there":   {imageName, `"registry.example.com":` + other + `,"registry.example.com/team":` + two + `,"registry.example.com/tea":` + other, registry},
		"a port":                    {"registry.example.com:5000/app", `"registry.example.com":` + other + `,"registry.example.com:5000":` + two, "registry.example.com:5000"},
		"Docker Hub":                {"docker.io/team/app", `"https://index.docker.io/v1/":` + two + `,"registry.example.com":` + other, "docker.io"},
		"Docker Hub by its name":    {"docker.io/team/app", `"docker.io":` + two, "docker.io"},
		"Docker Hub by the index's": {"index.docker.io/team/app", `"https://index.docker.io/v1/":` + two, "index.docker.io"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.user, w.password, w.document = user, password, `{"auths":{`+c.auths+`}}`
			r := w.run(c.image)
			if r.code != 0 {
				t.Fatalf("code %d, %q", r.code, r.line())
			}
			entries := r.entries(t)
			if e := entries[c.answer]; len(entries) != 1 || e.Username != user || e.Password != password {
				t.Errorf("%d entries, or not the right one for %s", len(entries), c.answer)
			}
		})
	}
}

// One settings file, whole and nothing more. Each refusal names the setting
// and holds no value, and nobody is asked.
func TestSettings(t *testing.T) {
	t.Parallel()
	sub := func(w *world, s string) map[string]any { return w.settings[s].(map[string]any) }
	set := func(section, name string, value any) func(*world) {
		return func(w *world) { sub(w, section)[name] = value }
	}
	type row struct {
		name, setting string
		change        func(*world)
	}
	rows := []row{
		{"an unknown name", "unknown_name", func(w *world) { w.settings["proxy"] = "http://192.0.2.1" }},
		{"an unknown name inside", "unknown_name", set("store", "insecure_skip_verify", true)},
		{"other capitals", "unknown_name", func(w *world) { w.settings["CA_File"] = w.settings["ca_file"]; delete(w.settings, "ca_file") }},
		{"a name to look up", "store.connect_to", set("store", "connect_to", []string{"store.example.com:8200"})},
		{"no port", "identity.connect_to", set("identity", "connect_to", []string{"192.0.2.1"})},
		{"every address", "store.connect_to", set("store", "connect_to", []string{"0.0.0.0:8200"})},
		{"one address, not in a list", "identity.connect_to", set("identity", "connect_to", "192.0.2.1:443")},
		{"a list of none", "store.connect_to", set("store", "connect_to", []string{})},
		{"four addresses", "store.connect_to", set("store", "connect_to", []string{"192.0.2.1:1", "192.0.2.1:2", "192.0.2.1:3", "192.0.2.1:4"})},
		{"a bad address behind a good one", "identity.connect_to", set("identity", "connect_to", []string{"192.0.2.1:443", "sign-in.example.com:443"})},
		{"an address twice", "identity.connect_to", set("identity", "connect_to", []string{"192.0.2.1:443", "192.0.2.2:443", "192.0.2.1:443"})},
		{"an address twice, spelled otherwise", "store.connect_to", set("store", "connect_to", []string{"192.0.2.1:443", "[::ffff:192.0.2.1]:443"})},
		{"a null in the list", "store.connect_to", set("store", "connect_to", []any{"192.0.2.1:443", nil})},
		{"no TLS", "store.url", set("store", "url", "http://store.example.com")},
		{"a path", "store.url", set("store", "url", "https://store.example.com/v1")},
		{"a login in the URL", "identity.token_endpoint", set("identity", "token_endpoint", "https://u:p@sign-in.example.com/token")},
		{"no TLS at the endpoint", "identity.token_endpoint", set("identity", "token_endpoint", "http://sign-in.example.com/token")},
		{"a mount that climbs", "store.logins_mount", set("store", "logins_mount", "../sys")},
		{"a role that is a number", "store.sign_in_role", set("store", "sign_in_role", 7)},
		{"a null", "store.namespace", set("store", "namespace", nil)},
		{"a certificate file that is none", "ca_file", func(w *world) { w.settings["ca_file"] = w.write("bad.pem", []byte("x")) }},
		{"a certificate file that is not there", "ca_file", func(w *world) { w.settings["ca_file"] = filepath.Join(w.dir, "none") }},
		{"a relative path", "ca_file", func(w *world) { w.settings["ca_file"] = "ca.pem" }},
		{"a relative log", "log_socket", func(w *world) { w.settings["log_socket"] = "log" }},
	}
	for _, name := range []string{"identity", "store", "ca_file", "log_socket"} {
		rows = append(rows, row{"without " + name, name, func(w *world) { delete(w.settings, name) }})
	}
	for section, names := range map[string][]string{"identity": {"connect_to", "token_endpoint"}, "store": {"connect_to", "url", "namespace", "sign_in_mount", "sign_in_role", "logins_mount", "logins_field"}} {
		for _, name := range names {
			rows = append(rows, row{"without " + section + "." + name, section + "." + name, func(w *world) { delete(sub(w, section), name) }},
				row{"an empty " + section + "." + name, section + "." + name, set(section, name, "")})
		}
	}
	refused := func(t *testing.T, w *world, r result, setting string) {
		t.Helper()
		if r.code != 1 || r.stdout != "" || r.field("outcome") != "settings_refused" || r.field("setting") != setting || len(w.requests) != 0 {
			t.Errorf("code %d, %q, want setting=%s; %d requests", r.code, r.line(), setting, len(w.requests))
		}
	}
	for _, c := range rows {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			c.change(w)
			refused(t, w, w.run(imageName), c.setting)
		})
	}
	for name, change := range map[string]func(string) string{
		"no JSON": func(s string) string { return "a: b" }, "more behind it": func(s string) string { return s + "{}" }, "a name twice": func(s string) string { return `{"log_socket":"/dev/log",` + s[1:] },
		"cut short": func(s string) string { return s[:len(s)-1] }, "a list": func(s string) string { return "[" + s + "]" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			s, _ := json.Marshal(w.settings)
			refused(t, w, w.runWith(requestFor(imageName, w.clusterToken), nil, "--config", w.write("settings.json", []byte(change(string(s))))), "file")
		})
	}
	for name, path := range map[string]string{"not there": "/nonexistent/settings.json", "a relative path": "settings.json"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			refused(t, w, w.runWith(requestFor(imageName, w.clusterToken), nil, "--config", path), "file")
		})
	}
}

// Nothing around the program changes what it does: not the environment, not a
// proxy, not a file in its folder.
func TestNothingElseSteers(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	proxied := make(chan string, 9)
	proxy := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { proxied <- r.Host; rw.WriteHeader(502) }))
	t.Cleanup(proxy.Close)
	other := newAuthority(t)
	env := []string{"HTTPS_PROXY=" + proxy.URL, "https_proxy=" + proxy.URL, "ALL_PROXY=" + proxy.URL, "HTTP_PROXY=" + proxy.URL,
		"SSL_CERT_FILE=" + w.write("other.pem", other.pem), "SSL_CERT_DIR=" + w.dir, "SSLKEYLOGFILE=" + filepath.Join(w.dir, "keys"), "GODEBUG=http2debug=2,netdns=2", "GOTRACEBACK=crash",
		"VAULT_ADDR=http://127.0.0.1:1", "VAULT_TOKEN=x", "VAULT_NAMESPACE=x", "VAULT_SECRET_PATH=x", "BAO_ADDR=http://127.0.0.1:1", "LOG_FILE=" + filepath.Join(w.dir, "file.log"), "LOG_LEVEL=debug"}
	r := w.run(imageName, env...)
	if r.code != 0 || r.field("outcome") != "served" || r.stderr != "" {
		t.Errorf("code %d, %q, standard error %d bytes", r.code, r.line(), len(r.stderr))
	}
	if len(proxied) != 0 {
		t.Error("a proxy was asked")
	}
	for _, f := range []string{"keys", "file.log"} {
		if _, err := os.Stat(filepath.Join(w.dir, f)); err == nil {
			t.Errorf("a file %s was made", f)
		}
	}
	// The environment's authority is not trusted beside the file's.
	w2 := newWorld(t)
	s := w2.serve("identity", other.server(t, identityName, time.Now().Add(time.Hour)), http.HandlerFunc(w2.identityService))
	w2.roads("identity", s.Listener.Addr().String())
	if r := w2.run(imageName, env...); r.field("outcome") != "identity_untrusted" {
		t.Errorf("%q: an authority that only the environment names", r.line())
	}
}

// While it runs, the program has no environment and may leave no core dump.
func TestMemoryStays(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	asked := make(chan bool, 1)
	w.onTrade = func(rw http.ResponseWriter, r *http.Request) { asked <- true; silent(rw, r) }
	c := exec.Command(binary, "--config", w.settingsFile())
	c.Stdin, c.Env = strings.NewReader(requestFor(imageName, w.clusterToken)), []string{"SOME=thing"}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Wait() }()
	select {
	case <-asked:
	case <-time.After(20 * time.Second):
		t.Fatal("the program asked nobody")
	}
	proc := "/proc/" + strconv.Itoa(c.Process.Pid)
	limits, err := os.ReadFile(proc + "/limits")
	if err != nil || !regexp.MustCompile(`(?m)^Max core file size +0 +0 `).Match(limits) {
		t.Errorf("a core dump is allowed (%v)", err)
	}
	// A program that may not be dumped hides this file from everybody but root, its own user too.
	env, err := os.ReadFile(proc + "/environ")
	if os.Geteuid() == 0 && (err != nil || len(env) != 0) || os.Geteuid() != 0 && !errors.Is(err, fs.ErrPermission) {
		t.Errorf("%d bytes of an environment, %v", len(env), err)
	}
}

// A redirect is not followed, wherever it leads.
func TestNoRedirect(t *testing.T) {
	t.Parallel()
	followed := make(chan bool, 9)
	w := newWorld(t)
	target := w.serve("elsewhere", w.ca.server(t, "127.0.0.1", time.Now().Add(time.Hour)), http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed <- true }))
	for _, to := range []string{target.URL, "https://" + storeName + "/v1/elsewhere"} {
		w.onRead = func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, to, http.StatusFound) }
		if r := w.run(imageName); r.field("outcome") != "store_error" || r.field("status") != "302" {
			t.Errorf("%q", r.line())
		}
	}
	if len(followed) != 0 || slices.Contains(w.asked("store"), "GET elsewhere") {
		t.Error("a redirect was followed")
	}
}

// Requests the kubelet would not send get no answer, and nobody is asked.
func TestRequests(t *testing.T) {
	t.Parallel()
	good := requestFor(imageName, "x.y.z")
	for name, in := range map[string]string{
		"nothing": "", "no JSON": "x", "another version": strings.Replace(good, "/v1", "/v1beta1", 1), "another kind": strings.Replace(good, "ProviderRequest", "ProviderResponse", 1),
		"no token": requestFor(imageName, ""), "no registry": requestFor("app", "x.y.z"), "an empty name": requestFor("", "x.y.z"), "a registry that is none": requestFor("a b\n/app", "x.y.z"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			if r := w.runWith(in, nil, "--config", w.settingsFile()); r.code != 1 || r.stdout != "" || r.field("outcome") != "request_refused" || len(w.requests) != 0 {
				t.Errorf("code %d, %q, %d requests", r.code, r.line(), len(w.requests))
			}
		})
	}
	for _, args := range [][]string{{}, {"--config"}, {"--config", "/x", "--log-level", "debug"}, {"-config", "/x"}, {"--vault-addr", "x"}} {
		if r := newWorld(t).runWith(good, nil, args...); r.code != 2 || r.stdout != "" {
			t.Errorf("%q: code %d", args, r.code)
		}
	}
}

// Without the machine's log the line goes to standard error, and the app gets
// its image all the same.
func TestNoMachineLog(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.settings["log_socket"] = filepath.Join(w.dir, "nobody")
	if r := w.run(imageName); r.code != 0 || len(r.logged) != 0 || !strings.HasPrefix(r.stderr, "outcome=served ") || len(r.entries(t)) != 1 {
		t.Errorf("code %d, standard error %q", r.code, r.stderr)
	}
}

// What a service writes into an odd place comes out nowhere. runWith looks for
// it after every run; here every place holds a secret.
func TestHostileAnswers(t *testing.T) {
	t.Parallel()
	for name, set := range map[string]func(*world, http.HandlerFunc){
		"trade": func(w *world, h http.HandlerFunc) { w.onTrade = h }, "sign-in": func(w *world, h http.HandlerFunc) { w.onSignIn = h },
		"read": func(w *world, h http.HandlerFunc) { w.onRead = h }, "end": func(w *world, h http.HandlerFunc) { w.onEnd = h },
	} {
		for _, status := range []int{200, 302, 400, 401, 403, 404, 500, 999} {
			t.Run(name+" "+http.StatusText(status), func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				set(w, func(rw http.ResponseWriter, _ *http.Request) {
					all := w.password + " " + w.appToken + " " + w.storeToken
					rw.Header().Set("Location", "https://"+w.password+".example.com/"+w.storeToken)
					rw.Header().Set("Retry-After", all)
					answer(status, `{"error":"`+all+`","error_description":"`+all+`","errors":["`+all+`"],"auth":{"client_token":"`+strings.ReplaceAll(all, " ", "\\n")+`"},"data":{"data":{"text":"`+all+`"}},"warnings":["`+all+`"]}`)(rw, nil)
				})
				if r := w.run(imageName); r.line() == "" {
					t.Error("no line")
				}
			})
		}
	}
	t.Run("a stream without an end", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.onRead = func(rw http.ResponseWriter, r *http.Request) {
			for chunk := []byte(strings.Repeat(w.password, 1000)); r.Context().Err() == nil; {
				if _, err := rw.Write(chunk); err != nil {
					return
				}
			}
		}
		if r := w.run(imageName); r.field("outcome") != "store_unreadable" {
			t.Errorf("%q", r.line())
		}
	})
	t.Run("a handshake that breaks", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{w.ca.server(t, storeName, time.Now().Add(time.Hour))}, MaxVersion: tls.VersionTLS11, MinVersion: tls.VersionTLS10})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for c, err := l.Accept(); err == nil; c, err = l.Accept() {
				go func(c net.Conn) { _ = c.(*tls.Conn).Handshake(); _ = c.Close() }(c)
			}
		}()
		w.roads("store", l.Addr().String())
		if r := w.run(imageName); r.code != 0 || r.field("outcome") != "store_unreachable" {
			t.Errorf("%q", r.line())
		}
	})
}
