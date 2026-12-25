package cmd_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// These tests hold the promised 30 seconds on the built program and a real
// clock, from the moment it is started to the moment it is gone, which is when
// the kubelet reads the answer.
const promised = 30 * time.Second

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
// has its answer all the same.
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
		time.Sleep(4 * time.Second)
		if f, err := os.OpenFile(late, os.O_WRONLY, 0); err == nil {
			_, _ = f.Write(settings)
			_ = f.Close()
		}
	}()
	r := w.runWith(requestFor(imageName, w.clusterToken), nil, "--config", late)
	if r.code != 0 || r.field("outcome") != "store_unreachable" || r.field("sign_in_ended") != "false" {
		t.Fatalf("code %d, %q after %v", r.code, r.line(), r.took)
	}
	if e, ok := r.entries(t)[registry]; !ok || e.Username != "" {
		t.Error("not one entry without a login")
	}
	if r.took < 26*time.Second || r.took > promised {
		t.Errorf("it took %v, want about 28 seconds and never more than %v", r.took, promised)
	}
	t.Logf("it took %v", r.took)
}

// What waits for ever outside the calls ends the program too, with a failure.
func TestStuck(t *testing.T) {
	t.Parallel()
	fullPipe := func(t *testing.T) *os.File {
		r, f, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = r.Close(), f.Close() })
		for err == nil {
			_ = f.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			_, err = f.Write(make([]byte, 1))
		}
		return f
	}
	for name, set := range map[string]func(*testing.T, *world, *exec.Cmd){
		"settings that never come": func(_ *testing.T, w *world, c *exec.Cmd) { c.Args[2] = w.pipe("never.json") },
		"an answer nobody reads":   func(t *testing.T, _ *world, c *exec.Cmd) { c.Stdout = fullPipe(t) },
		"a failure nobody reads": func(t *testing.T, w *world, c *exec.Cmd) {
			c.Args[2], c.Stderr = "/nonexistent/settings.json", fullPipe(t)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			c := exec.CommandContext(ctx, binary, "--config", w.settingsFile())
			var stderr bytes.Buffer
			c.Stdin, c.Stderr, c.Env = strings.NewReader(requestFor(imageName, w.clusterToken)), &stderr, []string{}
			set(t, w, c)
			start := time.Now()
			err := c.Run()
			took := time.Since(start)
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 || took > promised {
				t.Errorf("%v after %v, want a failure of its own within %v", err, took, promised)
			}
			if c.Stderr == &stderr && !strings.HasPrefix(stderr.String(), "outcome=out_of_time ") {
				t.Errorf("standard error %q", stderr.String())
			}
		})
	}
}
