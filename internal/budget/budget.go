// Package budget is the program's whole time, in one place. No other file
// holds a limit of its own.
//
// Every limit is an instant, counted from the program's first statement. The
// kubelet reads the answer when the program has ended, and drops it when the
// program failed. So the answer comes before all that can wait and is not part
// of it: the sign-in's end and the log.
//
// Time that runs out is "nobody refused" in one case only: the services used it
// up, in the calls that decide. Time that the program lost itself, before the
// calls, between them or after them, fails the run.
package budget

import "time"

// The limits.
const (
	// Begin is the last moment for the first call that decides. By then the
	// settings and the request are there, or the run fails and nobody is asked.
	Begin = 5 * time.Second
	// Decide cuts off the three calls that decide, as "nobody refused".
	Decide = 18 * time.Second
	// Answer is when the kubelet has taken the whole answer, or the run fails.
	Answer = 20 * time.Second
	// End cuts off the end of the sign-in.
	End = 25 * time.Second
	// Log is when the machine's log has taken the line, or does not get it.
	Log = 27 * time.Second
	// Exit ends the program whatever it still waits for.
	Exit = 28 * time.Second
	// Promise is when the program is gone, counted from the moment the kubelet
	// started it. The kubelet waits twice as long.
	Promise = 30 * time.Second
)

// The longest that each wait may take of its own.
const (
	// Call is one call to one address whole: connection, handshake and answer.
	// The end of the sign-in has as much for all addresses together.
	Call = 4 * time.Second
	// Own is the program's own work from the first call that decides until an
	// answer without a login is out, beside the calls. When it took more, the
	// program was held up, and a silence is not the service's.
	Own = time.Second
	// Connect is a connection, and then the handshake: an address that is
	// switched off costs this and not a whole call.
	Connect = 2 * time.Second
	// Line is the machine's log taking the line.
	Line = time.Second
	// LastWord is standard error taking the line of a program that Exit ends.
	LastWord = 100 * time.Millisecond
)

// Within is when a wait that begins now must be over: after the longest it may
// take of its own, and by its phase's limit whenever it began.
func Within(start time.Time, limit, wait time.Duration) time.Time {
	if own := time.Now().Add(wait); own.Before(start.Add(limit)) {
		return own
	}
	return start.Add(limit)
}

// Phase is one row of the table.
type Phase struct {
	Name string
	// Until is the phase's limit. The next one begins then at the latest.
	Until time.Duration
	// Waits is the longest the phase waits when each of its waits takes all it
	// may. It is 0 where nothing but the limit bounds the wait.
	Waits time.Duration
	// Reserve is what must be left over for the program's own work.
	Reserve time.Duration
}

// Table is the program's time from its first statement to its end. A phase
// that begins as late as it may, and waits as long as it may, is over by its
// limit with its reserve unused: budget_test.go computes it.
var Table = []Phase{
	{"begin", Begin, 0, 0},
	// One address for each service, at its slowest, is heard to the end: a
	// service that says no is never reported as down for want of time.
	{"decide", Decide, 3 * Call, Own},
	{"answer", Answer, 0, time.Second},
	{"end", End, Call, time.Second},
	{"log", Log, Line, time.Second},
	{"exit", Exit, LastWord, 500 * time.Millisecond},
	// Before the first statement the system starts the program, twice when it
	// was given an environment (package confine). After Exit it clears it away.
	{"promise", Promise, 0, 2 * time.Second},
}
