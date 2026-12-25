package cmd_test

import (
	"net/http"
	"slices"
	"strconv"
	"testing"
	"time"
)

const (
	tradePath  = "/realms/example/token"
	signInPath = "/v1/auth/a-door/login"
	readPath   = "/v1/logins/data/dev/acme"
	endPath    = "/v1/auth/token/revoke-self"
)

var threeCalls = map[string]struct{ service, path, refused string }{
	"trade":   {"identity", tradePath, "identity_refused"},
	"sign-in": {"store", signInPath, "store_refused"},
	"read":    {"store", readPath, "store_refused"},
}

// good is the address of a service's first server.
func (w *world) good(service string) string {
	if service == "store" {
		return w.store.Listener.Addr().String()
	}
	return w.identity.Listener.Addr().String()
}

func (w *world) served(r result, moved string) {
	w.t.Helper()
	if r.code != 0 || r.field("outcome") != "served" || r.field("moved") != moved || r.field("sign_in_ended") != "true" {
		w.t.Fatalf("code %d, %q, want the login and moved=%q", r.code, r.line(), moved)
	}
	if e := r.entries(w.t)[registry]; e.Username != w.user || e.Password != w.password {
		w.t.Error("not the login")
	}
}

// The addresses are tried in the file's order, and none after the one that
// answers.
func TestAddressOrder(t *testing.T) {
	t.Parallel()
	t.Run("the first answers", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.roads("identity", w.good("identity"), w.another("identity", "identity 2", nil))
		w.roads("store", w.good("store"), w.another("store", "store 2", nil))
		w.served(w.run(imageName), "")
		if n := len(w.asked("identity 2")) + len(w.asked("store 2")); n != 0 {
			t.Errorf("the second addresses were asked %d times", n)
		}
	})
	t.Run("the second answers", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.roads("identity", dead(t), w.good("identity"), w.another("identity", "identity 3", nil))
		w.roads("store", dead(t), w.good("store"), w.another("store", "store 3", nil))
		w.served(w.run(imageName), "2")
		if n := len(w.asked("identity 3")) + len(w.asked("store 3")); n != 0 {
			t.Errorf("the third addresses were asked %d times", n)
		}
	})
	t.Run("the third answers", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.roads("identity", dead(t), dead(t), w.good("identity"))
		w.roads("store", dead(t), dead(t), w.good("store"))
		w.served(w.run(imageName), "4")
	})
}

// Whatever says nothing about the app sends the program on to the next
// address, at each of the three calls that decide.
func TestDownGoesOn(t *testing.T) {
	t.Parallel()
	downs := map[string]http.HandlerFunc{
		"no answer": silent, "cut off": cut, "200, not JSON": answer(200, "<html>"),
		"a redirect": func(rw http.ResponseWriter, r *http.Request) {
			http.Redirect(rw, r, "https://"+storeName+"/v1/elsewhere", http.StatusTemporaryRedirect)
		},
	}
	for _, status := range []int{408, 429, 500, 502, 503, 504} {
		downs[strconv.Itoa(status)] = answer(status, "")
	}
	for call, c := range threeCalls {
		row := func(name string, h http.HandlerFunc) {
			t.Run(call+": "+name, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				w.roads(c.service, w.another(c.service, "bad", h, c.path), w.good(c.service))
				w.served(w.run(imageName), "1")
				if len(w.asked("bad")) == 0 {
					t.Error("the first address was not asked")
				}
			})
		}
		for name, h := range downs {
			row(name, h)
		}
		switch call {
		case "trade":
			row("400 that speaks of the service", answer(400, `{"error":"temporarily_unavailable"}`))
		case "sign-in":
			row("400, no keys to check with", answer(400, `{"errors":["error configuring token validator: keyset configuration error: x"]}`))
		}
	}
}

// Down is said only when every address was down.
func TestEveryAddressDown(t *testing.T) {
	t.Parallel()
	for service, reason := range map[string]string{"identity": "identity_error", "store": "store_error"} {
		t.Run(service, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			paths := []string{tradePath, signInPath}
			w.roads(service, dead(t), w.another(service, "two", answer(502, ""), paths...), w.another(service, "three", answer(503, ""), paths...))
			r := w.run(imageName)
			if r.code != 0 || r.field("outcome") != reason || r.field("status") != "503" || r.field("moved") != "2" {
				t.Fatalf("code %d, %q", r.code, r.line())
			}
			if e, ok := r.entries(t)[registry]; !ok || e.Username != "" || e.Password != "" {
				t.Error("not one entry without a login")
			}
			if len(w.asked("two")) != 1 || len(w.asked("three")) != 1 {
				t.Errorf("asked %d and %d times, want once each", len(w.asked("two")), len(w.asked("three")))
			}
		})
	}
}

// A refusal is the end, whichever address it comes from. It is never taken to
// another one, and an address that was down before it does not soften it.
func TestRefusalIsFinal(t *testing.T) {
	t.Parallel()
	for call, c := range threeCalls {
		for _, status := range []int{400, 401, 403, 404} {
			refused := c.refused
			if call == "read" && status == 404 {
				refused = "login_not_there"
			}
			for name, before := range map[string]func(*testing.T) []string{
				"":                    func(*testing.T) []string { return nil },
				" after one was down": func(t *testing.T) []string { return []string{dead(t)} },
			} {
				t.Run(call+": "+strconv.Itoa(status)+name, func(t *testing.T) {
					t.Parallel()
					w := newWorld(t)
					w.roads(c.service, append(before(t), w.another(c.service, "no", answer(status, "{}"), c.path), w.good(c.service))...)
					r := w.run(imageName)
					if r.code != 1 || r.stdout != "" || r.field("outcome") != refused || r.field("status") != strconv.Itoa(status) {
						t.Errorf("code %d, %d bytes of an answer, %q, want %s", r.code, len(r.stdout), r.line(), refused)
					}
					if n := len(w.asked(c.service)); n != 0 {
						t.Errorf("another address was asked %d times after the refusal", n)
					}
				})
			}
		}
	}
	// What the store holds is the store's word too, whatever its address.
	t.Run("no login named", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.metadata = nil
		w.roads("store", w.good("store"), w.another("store", "store 2", nil))
		if r := w.run(imageName); r.code != 1 || r.field("outcome") != "no_login_named" || len(w.asked("store 2")) != 0 {
			t.Errorf("code %d, %q, the second asked %d times", r.code, r.line(), len(w.asked("store 2")))
		}
	})
}

// After the sign-in the store is asked where it answered, and elsewhere only
// when that address goes down in between.
func TestStoreStaysWhereItAnswered(t *testing.T) {
	t.Parallel()
	all := []string{"POST auth/a-door/login", "GET logins/data/dev/acme", "POST auth/token/revoke-self"}
	t.Run("it stays", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.roads("store", w.another("store", "bad", answer(502, ""), signInPath), w.good("store"))
		w.served(w.run(imageName), "1")
		if got := w.asked("bad"); !slices.Equal(got, all[:1]) {
			t.Errorf("the address that was down was asked for %q", got)
		}
		if got := w.asked("store"); !slices.Equal(got, all) {
			t.Errorf("the address that signed in was asked for %q", got)
		}
	})
	t.Run("it goes down at the read", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.roads("store", w.good("store"), w.another("store", "store 2", answer(502, ""), readPath), w.another("store", "store 3", nil))
		w.onRead = answer(502, "")
		r := w.run(imageName) // every address leads to the same store, and onRead is the same behind each
		if r.code != 0 || r.field("outcome") != "store_error" || r.field("moved") != "2" || r.field("sign_in_ended") != "true" {
			t.Errorf("code %d, %q", r.code, r.line())
		}
	})
	t.Run("it goes down at the end", func(t *testing.T) {
		t.Parallel()
		w := newWorld(t)
		w.roads("store", w.another("store", "bad", answer(502, ""), endPath), w.good("store"))
		w.served(w.run(imageName), "1")
		if got := w.asked("store"); !slices.Equal(got, all[2:]) {
			t.Errorf("the second address was asked for %q", got)
		}
	})
}

// Every address must show a certificate for the service's own name, from the
// settings' authority. One that does not is sent nothing, and the program goes
// on.
func TestEveryAddressIsChecked(t *testing.T) {
	t.Parallel()
	other := newAuthority(t)
	for service, c := range map[string]struct{ name, wrong, reason string }{
		"identity": {identityName, storeName, "identity_untrusted"},
		"store":    {storeName, identityName, "store_untrusted"},
	} {
		for what, impostor := range map[string]func(*world) string{
			"for another name": func(w *world) string {
				return w.serve("impostor", w.ca.server(t, c.wrong, time.Now().Add(time.Hour)), answer(200, "{}")).Listener.Addr().String()
			},
			"for its address alone": func(w *world) string {
				return w.serve("impostor", w.ca.server(t, "127.0.0.1", time.Now().Add(time.Hour)), answer(200, "{}")).Listener.Addr().String()
			},
			"of another authority": func(w *world) string {
				return w.serve("impostor", other.server(t, c.name, time.Now().Add(time.Hour)), answer(200, "{}")).Listener.Addr().String()
			},
		} {
			t.Run(service+": "+what, func(t *testing.T) {
				t.Parallel()
				w := newWorld(t)
				w.roads(service, dead(t), impostor(w))
				if r := w.run(imageName); r.code != 0 || r.field("outcome") != c.reason || r.field("moved") != "1" {
					t.Errorf("code %d, %q, want %s", r.code, r.line(), c.reason)
				}
				w.roads(service, impostor(w), w.good(service))
				w.served(w.run(imageName), "1")
				if n := len(w.asked("impostor")); n != 0 {
					t.Errorf("it was sent %d requests", n)
				}
			})
		}
	}
}

// An address that is switched off costs two seconds, not the five that an
// answer may take.
func TestLostAddress(t *testing.T) {
	t.Parallel()
	for name, address := range map[string]func(*testing.T) string{"no connection": lost, "a connection and no word": mute} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.roads("identity", address(t), w.good("identity"))
			r := w.run(imageName)
			w.served(r, "1")
			if r.took < 1800*time.Millisecond || r.took > 4500*time.Millisecond {
				t.Errorf("it took %v, want about 2 seconds", r.took)
			}
		})
	}
}

// The worst that addresses can do, three for each service that take a request
// and say nothing: the kubelet has its answer within the promised 30 seconds,
// by its own clock. TestPromisedTime does the same without a real clock.
func TestTimeInAll(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.roads("identity", w.another("identity", "i1", silent, tradePath), w.another("identity", "i2", silent, tradePath), w.good("identity"))
	w.roads("store", w.another("store", "s1", silent, signInPath, readPath, endPath), w.another("store", "s2", silent, signInPath, readPath, endPath),
		w.another("store", "s3", silent, readPath, endPath))
	r := w.run(imageName)
	if r.code != 0 || r.field("outcome") != "store_unreachable" || r.field("sign_in_ended") != "false" {
		t.Errorf("code %d, %q", r.code, r.line())
	}
	if e, ok := r.entries(t)[registry]; !ok || e.Username != "" {
		t.Error("not one entry without a login")
	}
	if r.took < 26*time.Second || r.took > 30*time.Second {
		t.Errorf("it took %v, want about 27 seconds and never more than 30", r.took)
	}
	t.Logf("it took %v", r.took)
}

// The end of the sign-in decides nothing: all addresses together have the five
// seconds of one, and the app has its login.
func TestSilentEnd(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.onEnd = silent
	w.roads("store", w.good("store"), w.another("store", "store 2", nil), w.another("store", "store 3", nil))
	r := w.run(imageName)
	if r.code != 0 || r.field("outcome") != "served" || r.field("sign_in_ended") != "false" || r.took > 8*time.Second {
		t.Errorf("code %d, %q after %v", r.code, r.line(), r.took)
	}
}
