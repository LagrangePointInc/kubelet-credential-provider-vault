// Package credentialFetcher gets the one registry login an image needs.
package credentialFetcher

import (
	"context"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/outcome"
	credentialproviderV1 "k8s.io/kubelet/pkg/apis/credentialprovider/v1"
)

// CredentialFetcher fetches the login for one registry. The AuthConfig is nil
// unless the outcome's reason is outcome.LoginServed.
type CredentialFetcher interface {
	Fetch(ctx context.Context, serviceAccountToken, registry, repository string) (*credentialproviderV1.AuthConfig, outcome.Outcome)
}
