package communicationInterface

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	credentialproviderV1 "k8s.io/kubelet/pkg/apis/credentialprovider/v1"
)

// StdIOCommunicationInterface is the kubelet at the program's standard input
// and output. It owns the run's one decision: see settle.
type StdIOCommunicationInterface struct {
	mu      sync.Mutex
	settled bool
	refusal error // once settled: nil when the kubelet is answered
}

func NewStdIOCommunicationInterface() *StdIOCommunicationInterface {
	return &StdIOCommunicationInterface{}
}

func (p *StdIOCommunicationInterface) ReadRequest(ctx context.Context) (*credentialproviderV1.CredentialProviderRequest, error) {
	// basic read from io.ReadAll(os.Stdin) is not possible because this wouldnt be context aware
	// so canceling the context in the main function would not stop the read and the program would hang

	// create pipe to read from stdin
	pipeReader, pipeWriter := io.Pipe()

	// goroutine to copy from stdin to the pipe
	go func() {
		// nolint:errcheck
		defer pipeWriter.Close() //gosec:disable G104
		_, err := io.Copy(pipeWriter, os.Stdin)
		if err != nil {
			pipeWriter.CloseWithError(err)
		}
	}()

	// create a reader from the pipe (this will work at the same time as the write above (because its a gotoutine))
	done := make(chan error, 1)
	var in []byte
	go func() {
		var err error
		in, err = io.ReadAll(pipeReader)
		done <- err
	}()

	// handle context cancellation
	select {
	case <-ctx.Done():
		// stop reading if the context is done
		// nolint:errcheck
		pipeReader.Close() //gosec:disable G104
		return nil, ctx.Err()
	case err := <-done:
		// reading completed
		if err != nil {
			return nil, fmt.Errorf("failed to read from stdin: %w", err)
		}
	}

	// unmarshal the request
	request := &credentialproviderV1.CredentialProviderRequest{}
	err := json.Unmarshal(in, request)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal request: %w", err)
	}

	// validate the request
	if request.APIVersion != credentialproviderV1.SchemeGroupVersion.String() {
		return nil, fmt.Errorf("invalid request: expected apiVersion %s, got %s", credentialproviderV1.SchemeGroupVersion.String(), request.APIVersion)
	}
	if request.Kind != "CredentialProviderRequest" {
		return nil, fmt.Errorf("invalid request: expected kind %s, got %s", "CredentialProviderRequest", request.Kind)
	}

	return request, nil
}

func (p *StdIOCommunicationInterface) WriteResponse(ctx context.Context, response *credentialproviderV1.CredentialProviderResponse) error {
	// marshal the response
	data, err := json.Marshal(response)
	if err != nil {
		return fmt.Errorf("failed to marshal response: %w", err)
	}
	if over(ctx) != nil {
		return p.settle(ctx, errNotWhole)
	}

	// write to stdout, which waits for ever when nobody reads it
	done := make(chan error, 1)
	go func() {
		_, err := os.Stdout.Write(append(data, '\n'))
		done <- p.settle(ctx, err)
	}()

	select {
	case <-ctx.Done():
		return p.settle(ctx, errNotWhole)
	case err := <-done:
		return err
	}
}

var (
	errNotWhole = errors.New("the answer is not whole")
	errRefused  = errors.New("the run was refused")
)

// over returns why the context is over, or nil. It looks at the clock itself:
// a context learns of its deadline from a timer, which can come late.
func over(ctx context.Context) error {
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return ctx.Err()
}

// settle decides, once and for the whole program, whether the kubelet is
// answered or refused, and returns nil for answered. The first call decides and
// every later one gets the same. It is answered when the whole answer is out
// (written is nil) and the context is not over at this moment. The kubelet
// takes nothing before the program has ended with 0, so what was written
// before a refusal has no effect, and nor has a write that ends after one.
//
// Nothing in here waits, so nobody waits for the lock.
func (p *StdIOCommunicationInterface) settle(ctx context.Context, written error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.settled {
		p.settled, p.refusal = true, written
		if written == nil {
			p.refusal = over(ctx)
		}
	}
	return p.refusal
}

// Answered reports what was decided. It alone gives the program's exit status.
// A run that nothing has decided yet is refused by asking, for good.
func (p *StdIOCommunicationInterface) Answered() bool {
	return p.settle(context.Background(), errRefused) == nil
}
