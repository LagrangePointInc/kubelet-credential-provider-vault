package provider_test

import (
	"context"
	"crypto/x509"
	"net"
	"os"
	"testing"
	"time"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/budget"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/communicationInterface"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/config"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/credentialFetcher"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/outcome"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/provider"
	credentialproviderV1 "k8s.io/kubelet/pkg/apis/credentialprovider/v1"
)

// then does something between the last call that decides and the answer.
type then struct {
	credentialFetcher.CredentialFetcher
	do func()
}

func (f then) Fetch(ctx context.Context, token, registry, repository string) (*credentialproviderV1.AuthConfig, outcome.Outcome, func(context.Context, *outcome.Outcome)) {
	auth, o, end := f.CredentialFetcher.Fetch(ctx, token, registry, repository)
	f.do()
	return auth, o, end
}

// A service was down, and then, before the answer, the program was stopped or
// held up. It fails, as it does when that happens in the calls (PLT403P6-2).
func TestBetweenCallsAndAnswer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := l.Addr().String()
	_ = l.Close()
	cfg := &config.Configuration{Roots: x509.NewCertPool()}
	cfg.Identity.ConnectTo, cfg.Identity.TokenEndpoint = []string{dead}, "https://sign-in.example.com/token"
	stdin, stdout := os.Stdin, os.Stdout
	t.Cleanup(func() { os.Stdin, os.Stdout = stdin, stdout })
	for what, c := range map[string]struct {
		do   func(cancel func())
		want outcome.Reason
	}{
		"nothing":  {func(func()) {}, outcome.IdentityUnreachable},
		"a signal": {func(cancel func()) { cancel() }, outcome.OutOfTime},
		"held up":  {func(func()) { time.Sleep(budget.Own + 100*time.Millisecond) }, outcome.OutOfTime},
	} {
		t.Run(what, func(t *testing.T) {
			in, request, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			answer, out, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = in.Close(), answer.Close() }()
			os.Stdin, os.Stdout = in, out
			_, _ = request.WriteString(`{"apiVersion":"credentialprovider.kubelet.k8s.io/v1","kind":"CredentialProviderRequest","image":"registry.example.com/app","serviceAccountToken":"x.y.z"}`)
			_ = request.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			k := communicationInterface.NewStdIOCommunicationInterface()
			f := then{credentialFetcher.NewStoreCredentialFetcher(cfg, "test"), func() { c.do(cancel) }}
			o := provider.NewKubeletCredentialProvider(k, f).Run(ctx, time.Now())
			_ = out.Close()
			n, _ := answer.Read(make([]byte, 4096))
			good := c.want.Kind() != outcome.Refused
			if o.Reason != c.want || k.Answered() != good || n > 0 != good {
				t.Errorf("%s, answered %v, %d bytes, want %s", o.Line(), k.Answered(), n, c.want.Name())
			}
		})
	}
}
