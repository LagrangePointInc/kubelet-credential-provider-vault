package communicationInterface

import (
	"context"

	credentialproviderV1 "k8s.io/kubelet/pkg/apis/credentialprovider/v1"
)

type CommunicationInterface interface {
	ReadRequest(ctx context.Context) (*credentialproviderV1.CredentialProviderRequest, error)
	// WriteResponse returns nil only when the whole answer was taken and the
	// context was not over by then. It gives up when the context is done.
	WriteResponse(ctx context.Context, response *credentialproviderV1.CredentialProviderResponse) error
}
