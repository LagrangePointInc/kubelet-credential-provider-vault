package provider

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/communicationInterface"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/credentialFetcher"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/outcome"
	metaV1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	credentialproviderV1 "k8s.io/kubelet/pkg/apis/credentialprovider/v1"
)

// Both are counted from the program's start; README.md, "Time", has them all.
const (
	// requestBy leaves the calls that decide 15 seconds at least. With less, a
	// service that would say no could be reported as down.
	requestBy = 7 * time.Second
	// servicesUntil is when the last call is cut off.
	servicesUntil = 27 * time.Second
)

// KubeletCredentialProvider answers one request of the kubelet.
type KubeletCredentialProvider struct {
	communicationInterface communicationInterface.CommunicationInterface
	credentialFetcher      credentialFetcher.CredentialFetcher
}

// NewKubeletCredentialProvider returns a provider.
func NewKubeletCredentialProvider(communicationInterface communicationInterface.CommunicationInterface, credentialFetcher credentialFetcher.CredentialFetcher) *KubeletCredentialProvider {
	return &KubeletCredentialProvider{
		communicationInterface: communicationInterface,
		credentialFetcher:      credentialFetcher,
	}
}

// Run reads the request, fetches the login and writes the answer. When the
// outcome's kind is outcome.Refused it writes none: the caller must exit with
// a failure, or the kubelet takes silence for an answer.
//
// When a service was down and nobody refused, the answer is an entry without a
// login. The kubelet asks before every start of a container, not only before a
// download. It lets an account use an image it fetched before only if the
// provider answered with an entry, so a failure here would keep an app down
// whose image is on the machine. The empty entry opens nothing: a registry
// treats it as no login.
//
// start is when the program started.
func (k *KubeletCredentialProvider) Run(ctx context.Context, start time.Time) outcome.Outcome {
	ctx, cancel := context.WithDeadline(ctx, start.Add(servicesUntil))
	defer cancel()
	inTime, cancel := context.WithDeadline(ctx, start.Add(requestBy))
	defer cancel()
	request, err := k.communicationInterface.ReadRequest(inTime)
	if err != nil || inTime.Err() != nil || request.ServiceAccountToken == "" {
		return outcome.Outcome{Reason: outcome.RequestRefused}
	}
	registry, repository, ok := splitImage(request.Image)
	if !ok {
		return outcome.Outcome{Reason: outcome.RequestRefused}
	}
	authConfig, o := k.credentialFetcher.Fetch(ctx, request.ServiceAccountToken, registry, repository)
	switch o.Reason.Kind() {
	case outcome.Refused:
		return o
	case outcome.Down:
		authConfig = &credentialproviderV1.AuthConfig{}
	}
	response := &credentialproviderV1.CredentialProviderResponse{
		CacheKeyType:  credentialproviderV1.ImagePluginCacheKeyType,
		CacheDuration: &metaV1.Duration{Duration: 0 * time.Second},
		Auth:          map[string]credentialproviderV1.AuthConfig{registry: *authConfig},
	}
	response.APIVersion = credentialproviderV1.SchemeGroupVersion.String()
	response.Kind = "CredentialProviderResponse"
	if k.communicationInterface.WriteResponse(ctx, response) != nil {
		o.Reason = outcome.AnswerUnsent
	}
	return o
}

var registryName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$`)

// splitImage parts an image's name, which the kubelet gives in full and
// without a tag, into the registry and the rest.
func splitImage(imageName string) (registry, repository string, ok bool) {
	registry, repository, ok = strings.Cut(imageName, "/")
	return registry, repository, ok && repository != "" && registryName.MatchString(registry)
}
