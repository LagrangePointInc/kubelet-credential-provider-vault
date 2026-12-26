package cmd_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/budget"
)

// These tests run the built program on a real clock, from the moment it is
// started to the moment it is gone, which is when the kubelet reads the answer.
// Each bound is one of package budget's limits, so a busy machine has at least
// the reserve that the table keeps there: a second or two. The program is given
// an environment, as by the kubelet, and so starts twice (package confine).
var kubeletEnv = []string{"PATH=/usr/bin:/bin"}

// pipe makes a named pipe: whoever opens it waits for the other side.
func (w *world) pipe(name string) string {
	w.t.Helper()
	p := filepath.Join(w.dir, name)
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		w.t.Fatal(err)
	}
	return p
}

// fullLog is a machine's log that nobody reads and that takes no further line.
func (w *world) fullLog() string {
	w.t.Helper()
	p := filepath.Join(w.dir, "full")
	l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: p, Net: "unixgram"})
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = l.Close() })
	// It is full when a new sender cannot leave even its first line. One sender
	// may run out of its own buffer long before.
	for range 1000 {
		c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: p, Net: "unixgram"})
		if err != nil {
			w.t.Fatal(err)
		}
		w.t.Cleanup(func() { _ = c.Close() })
		for n := 0; err == nil; n++ {
			_ = c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			if _, err = c.Write([]byte("x")); err != nil && n == 0 {
				return p
			}
		}
	}
	w.t.Fatal("the log still takes lines")
	return ""
}

// Every wait at its longest at once: the settings come late, every address
// takes its request and says nothing, and the log takes no line. The kubelet
// has its answer by the limit for it, and the program is gone in time.
func TestTimeInAll(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.roads("identity", w.another("identity", "i1", silent, tradePath), w.good("identity"))
	w.roads("store", w.another("store", "s1", silent, signInPath, readPath, endPath), w.another("store", "s2", silent, readPath, endPath),
		w.another("store", "s3", silent, readPath, endPath))
	w.settings["log_socket"] = w.fullLog()
	settings, err := os.ReadFile(w.settingsFile())
	if err != nil {
		t.Fatal(err)
	}
	late := w.pipe("late.json")
	go func() {
		time.Sleep(budget.Begin - 2*time.Second)
		if f, err := os.OpenFile(late, os.O_WRONLY, 0); err == nil {
			_, _ = f.Write(settings)
			_ = f.Close()
		}
	}()
	r := w.runWith(requestFor(imageName, w.clusterToken), kubeletEnv, "--config", late)
	if r.code != 0 || r.field("outcome") != "store_unreachable" || r.field("sign_in_ended") != "false" {
		t.Fatalf("code %d, %q after %v", r.code, r.line(), r.took)
	}
	if e, ok := r.entries(t)[registry]; !ok || e.Username != "" {
		t.Error("not one entry without a login")
	}
	if r.answered < budget.Decide || r.answered > budget.Answer {
		t.Errorf("the answer came after %v, want between %v and %v", r.answered, budget.Decide, budget.Answer)
	}
	if r.took > budget.Promise {
		t.Errorf("it took %v, want no more than %v", r.took, budget.Promise)
	}
	t.Logf("the answer came after %v, the end after %v", r.answered, r.took)
}

// A log that takes no line costs its second and not the answer.
func TestFullLog(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.settings["log_socket"] = w.fullLog()
	r := w.run(imageName)
	if r.code != 0 || r.field("outcome") != "served" || r.entries(t)[registry].Password != w.password {
		t.Fatalf("code %d, %q", r.code, r.line())
	}
	// Two phases come after the answer. Neither waits for anything else here.
	if after := r.took - r.answered; r.answered == 0 || after < budget.Line/2 || after > budget.Line+2*time.Second {
		t.Errorf("it ended %v after the answer, want about %v", after, budget.Line)
	}
}

// fullPipe is a pipe that nobody reads yet, with room for so many bytes more.
func fullPipe(t *testing.T, room int) (read, write *os.File) {
	t.Helper()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = read.Close(), write.Close() })
	const page = 4096
	if n, _, errno := syscall.Syscall(syscall.SYS_FCNTL, write.Fd(), syscall.F_SETPIPE_SZ, page); errno != 0 || n != page {
		t.Fatalf("a pipe of %d bytes: %v", n, errno)
	}
	if room < page { // whole pages alone: a full one takes nothing more
		if _, err := write.Write(make([]byte, page)); err != nil {
			t.Fatal(err)
		}
	}
	return read, write
}

// What waits for ever outside the calls does not keep the program, and the
// kubelet is told the truth about its answer: a success when it has the whole
// of it, whatever still waits, and a failure when it has none or a part.
func TestStuck(t *testing.T) {
	t.Parallel()
	const none, part, whole = "none", "part", "whole"
	for name, c := range map[string]struct {
		set     func(*testing.T, *world, *exec.Cmd)
		answer  string
		outcome string        // of its line in the machine's log, or else on standard error
		after   time.Duration // it cannot be over before
	}{
		"settings that never come": {func(_ *testing.T, w *world, c *exec.Cmd) { c.Args[2] = w.pipe("never.json") }, none, "out_of_time", budget.Exit},
		"a failure nobody reads": {func(t *testing.T, _ *world, c *exec.Cmd) {
			c.Args[2] = "/nonexistent/settings.json"
			_, c.Stderr = fullPipe(t, 0)
		}, none, "", budget.Exit},
		"an answer nobody reads": {func(t *testing.T, _ *world, c *exec.Cmd) { _, c.Stdout = fullPipe(t, 0) }, none, "answer_unsent", budget.Answer},
		"an answer read in part": {func(t *testing.T, w *world, c *exec.Cmd) {
			w.document = strings.Replace(w.document, w.password, w.password+strings.Repeat("x", 9000), 1)
			_, c.Stdout = fullPipe(t, 4096)
		}, part, "answer_unsent", budget.Answer},
		"a kubelet that went away": {func(t *testing.T, _ *world, c *exec.Cmd) {
			r, w := fullPipe(t, 0)
			_ = r.Close()
			c.Stdout = w
		}, none, "answer_unsent", 0},
		"a good answer, then a full log and an error nobody reads": {func(t *testing.T, w *world, c *exec.Cmd) {
			w.settings["log_socket"] = w.fullLog()
			c.Args[2] = w.settingsFile()
			_, c.Stderr = fullPipe(t, 0)
		}, whole, "", budget.Exit},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "--config", w.settingsFile())
			var stdout, stderr bytes.Buffer
			cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.Env = strings.NewReader(requestFor(imageName, w.clusterToken)), &stdout, &stderr, kubeletEnv
			c.set(t, w, cmd)
			start := time.Now()
			_ = cmd.Run()
			took := time.Since(start)
			code := 1
			if c.answer == whole {
				code = 0
			}
			if got := cmd.ProcessState.ExitCode(); got != code || took < c.after || took > budget.Promise {
				t.Errorf("code %d after %v, want %d after %v at least and within %v", got, took, code, c.after, budget.Promise)
			}
			line := stderr.String()
			buf := make([]byte, 65536)
			_ = w.log.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			if n, err := w.log.Read(buf); err == nil {
				_, line, _ = strings.Cut(string(buf[:n]), "]: ")
			}
			if c.outcome != "" && !strings.HasPrefix(line, "outcome="+c.outcome+" ") {
				t.Errorf("the line is %q, want %s", line, c.outcome)
			}
			if ended := strings.Contains(line, " sign_in_ended=true "); ended != (c.outcome == "answer_unsent") {
				t.Errorf("the line is %q: whatever becomes of the answer, the sign-in is ended", line)
			}
			if c.answer == whole && (result{stdout: stdout.String()}).entries(t)[registry].Password != w.password {
				t.Error("not the whole answer")
			}
		})
	}
}

// A program that was itself stopped, by a signal or by a machine that did not
// run it, does not know what a service would have said. It fails, and never
// answers as if the service were down. Several signals, as a program that let
// the two race would pass one.
func TestStopped(t *testing.T) {
	t.Parallel()
	for range 8 {
		stopped(t, "trade", func(p *os.Process) error { return p.Signal(syscall.SIGTERM) })
		stopped(t, "read", func(p *os.Process) error { return p.Signal(syscall.SIGTERM) })
	}
	stopped(t, "trade", func(p *os.Process) error {
		err := p.Signal(syscall.SIGSTOP)
		time.Sleep(budget.Call + budget.Own + time.Second)
		return errors.Join(err, p.Signal(syscall.SIGCONT))
	})
}

// stopped does something to the program while it waits for the answer to a call.
func stopped(t *testing.T, call string, stop func(*os.Process) error) {
	t.Helper()
	w := newWorld(t)
	asked := make(chan bool, 1)
	wait := func(rw http.ResponseWriter, r *http.Request) {
		asked <- true
		silent(rw, r)
	}
	if call == "read" {
		w.onRead = wait
	} else {
		w.onTrade = wait
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "--config", w.settingsFile())
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.Env = strings.NewReader(requestFor(imageName, w.clusterToken)), &stdout, &stderr, kubeletEnv
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	<-asked
	if err := stop(cmd.Process); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	line := stderr.String()
	if cmd.ProcessState.ExitCode() != 1 || stdout.Len() != 0 || !strings.HasPrefix(line, "outcome=out_of_time step="+call+" ") {
		t.Errorf("%s: code %d, %d bytes of an answer, %q", call, cmd.ProcessState.ExitCode(), stdout.Len(), line)
	}
	if ended := strings.Contains(line, " sign_in_ended=true "); ended != (call == "read") {
		t.Errorf("%s: %q, want a sign-in that was made ended", call, line)
	}
}

// The kubelet is answered or refused, and that is decided once, when the whole
// answer is out. The kubelet's pipe is full here, so the answer waits, and what
// happens then, or what the kubelet reads too late, counts (PLT403P6).
func TestDecidedOnce(t *testing.T) {
	t.Parallel()
	term := func(p *os.Process) error { return p.Signal(syscall.SIGTERM) }
	for name, c := range map[string]struct {
		down    bool                    // the identity service, else all is well
		slowEnd bool                    // the end of the sign-in waits
		do      func(*os.Process) error // done while the answer waits
		read    time.Duration           // when the kubelet reads, after the last call that decides
		outcome string
	}{
		"down, read at once":                  {down: true, outcome: "identity_error"},
		"down, then a signal":                 {down: true, do: term, read: 200 * time.Millisecond, outcome: "out_of_time"},
		"down, then held up":                  {down: true, read: budget.Own + 300*time.Millisecond, outcome: "out_of_time"},
		"served, read late":                   {read: 3 * time.Second, outcome: "served"},
		"served, then a signal":               {do: term, read: 200 * time.Millisecond, outcome: "served"},
		"served, read when the time is up":    {slowEnd: true, read: budget.Answer + time.Second, outcome: "answer_unsent"},
		"served, stopped until after the end": {do: func(p *os.Process) error { return p.Signal(syscall.SIGSTOP) }, read: budget.Exit + time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			decided := make(chan bool, 1)
			if c.down {
				w.onTrade = func(rw http.ResponseWriter, r *http.Request) {
					answer(502, "")(rw, r)
					decided <- true
				}
			} else {
				good := w.document
				w.onRead = func(rw http.ResponseWriter, _ *http.Request) {
					d, _ := json.Marshal(map[string]any{"data": map[string]any{"data": map[string]any{"text": good}}})
					_, _ = rw.Write(d)
					decided <- true
				}
			}
			if c.slowEnd {
				w.onEnd = silent
			}
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "--config", w.settingsFile())
			var stderr bytes.Buffer
			read, write := fullPipe(t, 0)
			cmd.Stdin, cmd.Stdout, cmd.Stderr, cmd.Env = strings.NewReader(requestFor(imageName, w.clusterToken)), write, &stderr, kubeletEnv
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			<-decided
			begun := time.Now()
			if c.do != nil {
				time.Sleep(100 * time.Millisecond) // for the answer to begin; it is as true when it has not
				if err := c.do(cmd.Process); err != nil {
					t.Fatal(err)
				}
			}
			time.Sleep(c.read - time.Since(begun))
			go func() { _, _ = io.Copy(io.Discard, read) }()
			_ = cmd.Process.Signal(syscall.SIGCONT)
			_ = cmd.Wait()
			want := 1
			if c.outcome != "" && c.outcome != "out_of_time" && c.outcome != "answer_unsent" {
				want = 0
			}
			line := stderr.String()
			buf := make([]byte, 65536)
			_ = w.log.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			if n, err := w.log.Read(buf); err == nil {
				_, line, _ = strings.Cut(string(buf[:n]), "]: ")
			}
			if got := cmd.ProcessState.ExitCode(); got != want || c.outcome != "" && !strings.HasPrefix(line, "outcome="+c.outcome+" ") {
				t.Errorf("code %d, %q, want %d and %s", got, line, want, c.outcome)
			}
		})
	}
}

// Go's libraries can write a line of their own to standard error, which the
// kubelet logs. This one, a server that speaks out of turn, is let out nowhere.
func TestLibraryIsSilent(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	said := canary()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{NextProtos: []string{"h2"}, Certificates: []tls.Certificate{w.ca.server(t, identityName, time.Now().Add(time.Hour))}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			// HTTP/2: settings, then a frame for a stream that nobody opened.
			_, _ = c.Write([]byte("\x00\x00\x00\x04\x00\x00\x00\x00\x00"))
			_, _ = c.Write(append([]byte{0, 0, byte(len(said)), 0, 0, 0, 0, 0, 99}, said...))
			time.Sleep(time.Second)
			_ = c.Close()
		}
	}()
	w.roads("identity", l.Addr().String())
	r := w.run(imageName)
	if r.code != 0 || r.field("outcome") != "identity_unreachable" || r.stderr != "" {
		t.Errorf("code %d, %q, standard error %q", r.code, r.line(), r.stderr)
	}
}
