// Package credentialFetcher gets the one registry login an image needs.
package credentialFetcher

import (
	"context"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/outcome"
	credentialproviderV1 "k8s.io/kubelet/pkg/apis/credentialprovider/v1"
)

// CredentialFetcher fetches the login for one registry.
type CredentialFetcher interface {
	// Fetch makes the calls that decide, until the context's deadline. The
	// AuthConfig is nil unless the outcome's reason is outcome.LoginServed.
	//
	// end is nil when there is no sign-in to end. It is for later, when the
	// kubelet has its answer: it can wait, and it decides nothing. It adds to
	// the outcome what it did.
	Fetch(ctx context.Context, serviceAccountToken, registry, repository string) (auth *credentialproviderV1.AuthConfig, o outcome.Outcome, end func(context.Context, *outcome.Outcome))
}
