// Package outcome holds every way a run can end and the one line that says
// which it was.
//
// The line cannot carry free text. Each field is a word from a closed list
// declared here, or a number: no method takes a string, an error or bytes, so
// a token, a login, an answer or a setting has no way into it.
package outcome

import (
	"strconv"
	"time"
)

// Kind says what the kubelet is told.
type Kind uint8

// The three kinds.
const (
	Refused Kind = iota // the run fails: an image already on the machine is not used
	Down                // an entry without a login: nobody refused, so an image this account fetched before may be used
	Served              // the login
)

// Reason is how a run ended. The zero value is InternalError.
type Reason struct{ c uint8 }

type row struct {
	name string
	kind Kind
}

// The closed list of reasons.
var (
	InternalError   = Reason{0} // a fault of the program
	SettingsRefused = Reason{1} // the settings file is missing, or not exactly as it must be
	RequestRefused  = Reason{2} // the kubelet's request is none the program knows
	AnswerUnsent    = Reason{3} // the answer could not be written to the kubelet

	LoginServed = Reason{4}

	IdentityUnreachable = Reason{5} // the identity service (the token endpoint) gave no answer
	IdentityUntrusted   = Reason{6} // its certificate did not check
	IdentityError       = Reason{7} // it answered, neither yes nor no
	IdentityUnreadable  = Reason{8} // it said yes, and the answer cannot be read
	IdentityRefused     = Reason{9} // it said no

	StoreUnreachable   = Reason{10} // the same five for the store
	StoreUntrusted     = Reason{11}
	StoreError         = Reason{12}
	StoreUnreadable    = Reason{13}
	StoreRefused       = Reason{14}
	StoreCannotCheck   = Reason{15} // the store's no, because it could not fetch the keys to check the sign-in with
	NoLoginNamed       = Reason{16} // the app's sign-in names no login
	LoginNotThere      = Reason{17} // the login it names is not in the store
	LoginUnusable      = Reason{18} // it is there, and is no Docker login document with a user and a password
	LoginOtherRegistry = Reason{19} // it holds nothing for this image's registry
	OutOfTime          = Reason{20} // the program was stopped or held up, by something else than a service
)

var rows = [...]row{
	{"internal_error", Refused}, {"settings_refused", Refused}, {"request_refused", Refused}, {"answer_unsent", Refused},
	{"served", Served},
	{"identity_unreachable", Down}, {"identity_untrusted", Down}, {"identity_error", Down}, {"identity_unreadable", Down}, {"identity_refused", Refused},
	{"store_unreachable", Down}, {"store_untrusted", Down}, {"store_error", Down}, {"store_unreadable", Down}, {"store_refused", Refused},
	{"store_cannot_check", Down},
	{"no_login_named", Refused}, {"login_not_there", Refused}, {"login_unusable", Refused}, {"login_for_another_registry", Refused},
	{"out_of_time", Refused},
}

// Name returns the reason's fixed word.
func (r Reason) Name() string { return rows[r.c].name }

// Kind returns what the kubelet is told.
func (r Reason) Kind() Kind { return rows[r.c].kind }

// All returns every reason, for tests.
func All() []Reason {
	all := make([]Reason, len(rows))
	for i := range rows {
		all[i] = Reason{uint8(i)}
	}
	return all
}

// Step is the call a run ended at. The zero value is none.
type Step struct{ c uint8 }

// The three calls whose answers decide.
var (
	Trade  = Step{1} // the app's cluster token for a token of its own sign-in
	SignIn = Step{2} // that token for the store's
	Read   = Step{3} // the login
)

var stepNames = [...]string{"", "trade", "sign_in", "read"}

// Setting is the settings file's part that was refused. The zero value is none.
type Setting struct{ c uint8 }

// The settings, by their names in the file.
var (
	File              = Setting{1} // the file cannot be read, is no JSON object, or holds a name twice
	Unknown           = Setting{2} // a name the program does not know
	IdentityConnectTo = Setting{3}
	IdentityEndpoint  = Setting{4}
	StoreConnectTo    = Setting{5}
	StoreURL          = Setting{6}
	StoreNamespace    = Setting{7}
	StoreSignInMount  = Setting{8}
	StoreSignInRole   = Setting{9}
	StoreLoginsMount  = Setting{10}
	StoreLoginsField  = Setting{11}
	CAFile            = Setting{12}
	LogSocket         = Setting{13}
	Identity          = Setting{14}
	Store             = Setting{15}
)

var settingNames = [...]string{
	"", "file", "unknown_name", "identity.connect_to", "identity.token_endpoint", "store.connect_to", "store.url",
	"store.namespace", "store.sign_in_mount", "store.sign_in_role", "store.logins_mount", "store.logins_field",
	"ca_file", "log_socket", "identity", "store",
}

// Name returns the setting's name in the file.
func (s Setting) Name() string { return settingNames[s.c] }

// Outcome is one run's end.
type Outcome struct {
	Reason   Reason
	Setting  Setting       // with SettingsRefused
	Step     Step          // the call that decided, when one did
	Status   int           // its HTTP status; 0 when there was no answer
	TokenAge time.Duration // the cluster token's age when the identity service refused it; 0 when not known
	SignedIn bool          // the store signed the program in
	Ended    bool          // and that sign-in was ended
	Moved    int           // how many times the program went on to a service's next address
	Took     time.Duration
	// Until is how long a Down holds, and is not in the line. From then on the
	// program itself has lost more time than it may, and does not know what a
	// service would have said.
	Until time.Time
}

// Line is the run's one line, without a newline.
func (o Outcome) Line() string {
	b := append(make([]byte, 0, 128), "outcome="...)
	b = append(b, o.Reason.Name()...)
	if o.Setting != (Setting{}) {
		b = append(append(b, " setting="...), o.Setting.Name()...)
	}
	if o.Step != (Step{}) {
		b = append(append(b, " step="...), stepNames[o.Step.c]...)
	}
	if o.Status > 0 {
		b = strconv.AppendInt(append(b, " status="...), int64(o.Status), 10)
	}
	if o.TokenAge > 0 {
		b = strconv.AppendInt(append(b, " token_age_s="...), int64(o.TokenAge/time.Second), 10)
	}
	if o.SignedIn {
		b = strconv.AppendBool(append(b, " sign_in_ended="...), o.Ended)
	}
	if o.Moved > 0 {
		b = strconv.AppendInt(append(b, " moved="...), int64(o.Moved), 10)
	}
	b = strconv.AppendInt(append(b, " ms="...), o.Took.Milliseconds(), 10)
	return string(b)
}
