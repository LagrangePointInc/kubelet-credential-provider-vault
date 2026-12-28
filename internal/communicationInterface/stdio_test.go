package communicationInterface_test

import (
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/communicationInterface"
	credentialproviderV1 "k8s.io/kubelet/pkg/apis/credentialprovider/v1"
)

// These tests put a pipe in standard output's place, so none runs beside another.

// output is standard output for one test. full takes nothing until read.
func output(t *testing.T, full bool) (read func() int) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	filled := 0
	if full {
		_ = w.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
		filled, _ = w.Write(make([]byte, 4<<20))
		_ = w.SetWriteDeadline(time.Time{})
	}
	t.Cleanup(func() {
		os.Stdout = stdout
		_, _ = r.Close(), w.Close()
	})
	return func() int { // how much of an answer is there
		_ = r.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		b, _ := io.ReadAll(r)
		return len(b) - filled
	}
}

// timerless is a context whose deadline has no timer that tells of it: as when
// the machine did not run the program for a while.
type timerless struct {
	context.Context
	deadline time.Time
}

func (c timerless) Deadline() (time.Time, bool) { return c.deadline, true }

var response = &credentialproviderV1.CredentialProviderResponse{}

// Whoever asks before the answer is whole has decided: the timer that ends the
// program and the answer cannot both be right.
func TestAskedFirst(t *testing.T) {
	output(t, false)
	k := communicationInterface.NewStdIOCommunicationInterface()
	if k.Answered() {
		t.Fatal("answered before there was an answer")
	}
	if err := k.WriteResponse(t.Context(), response); err == nil || k.Answered() {
		t.Errorf("a run that was refused is answered after all (%v)", err)
	}
}

// What was decided stays, whatever comes later.
func TestAnsweredStays(t *testing.T) {
	read := output(t, false)
	k := communicationInterface.NewStdIOCommunicationInterface()
	ctx, cancel := context.WithCancel(t.Context())
	err := k.WriteResponse(ctx, response)
	cancel()
	if err != nil || !k.Answered() || read() == 0 {
		t.Errorf("not answered: %v", err)
	}
}

// The clock is asked, and not only a timer: before the write and after it.
func TestLateWithoutTimer(t *testing.T) {
	read := output(t, false)
	k := communicationInterface.NewStdIOCommunicationInterface()
	if err := k.WriteResponse(timerless{t.Context(), time.Now().Add(-time.Nanosecond)}, response); err == nil || k.Answered() || read() != 0 {
		t.Errorf("an answer begun too late: %v", err)
	}
	read = output(t, true)
	k = communicationInterface.NewStdIOCommunicationInterface()
	go func() {
		time.Sleep(300 * time.Millisecond)
		read()
	}()
	if err := k.WriteResponse(timerless{t.Context(), time.Now().Add(100 * time.Millisecond)}, response); err == nil || k.Answered() {
		t.Errorf("an answer whole too late: %v", err)
	}
}

// An answer and a signal at the same moment: one of them was first, and
// everybody is told the same.
func TestTogether(t *testing.T) {
	answered := 0
	output := output(t, false)
	go func() {
		for t.Context().Err() == nil {
			output()
		}
	}()
	for i := range 2000 {
		k := communicationInterface.NewStdIOCommunicationInterface()
		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			time.Sleep(time.Duration(i%40) * time.Microsecond)
			cancel()
		}()
		asked := make(chan bool)
		go func() { // the timer
			<-ctx.Done()
			asked <- k.Answered()
		}()
		err := k.WriteResponse(ctx, response)
		timer := <-asked
		if (err == nil) != k.Answered() || k.Answered() != timer {
			t.Fatalf("the run was told %v, the exit status %v, the timer %v", err, k.Answered(), timer)
		}
		if timer {
			answered++
		}
	}
	t.Logf("%d of 2000 answered", answered)
}
