package provider

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/budget"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/communicationInterface"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/credentialFetcher"
	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/outcome"
	metaV1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	credentialproviderV1 "k8s.io/kubelet/pkg/apis/credentialprovider/v1"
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

// Run reads the request, fetches the login, writes the answer and then ends the
// sign-in. When the outcome's kind is outcome.Refused the kubelet was given no
// whole answer by the limit for it.
//
// When a service was down and nobody refused, the answer is an entry without a
// login. The kubelet asks before every start of a container, not only before a
// download. It lets an account use an image it fetched before only if the
// provider answered with an entry, so a failure here would keep an app down
// whose image is on the machine. The empty entry opens nothing: a registry
// treats it as no login.
//
// start is when the program started: package budget counts from there.
func (k *KubeletCredentialProvider) Run(ctx context.Context, start time.Time) outcome.Outcome {
	reading, cancel := context.WithDeadline(ctx, start.Add(budget.Begin))
	defer cancel()
	request, err := k.communicationInterface.ReadRequest(reading)
	if err != nil || request.ServiceAccountToken == "" {
		return outcome.Outcome{Reason: outcome.RequestRefused}
	}
	registry, repository, ok := splitImage(request.Image)
	if !ok {
		return outcome.Outcome{Reason: outcome.RequestRefused}
	}
	deciding, cancel := context.WithDeadline(ctx, start.Add(budget.Decide))
	defer cancel()
	authConfig, o, end := k.credentialFetcher.Fetch(deciding, request.ServiceAccountToken, registry, repository)
	// Until when the answer holds, and whether a signal undoes it. A login is the
	// store's word, and holds.
	holding, until := context.WithoutCancel(ctx), start.Add(budget.Answer)
	if o.Reason.Kind() == outcome.Down {
		authConfig = &credentialproviderV1.AuthConfig{}
		holding = ctx
		if o.Until.Before(until) {
			until = o.Until
		}
	}
	if o.Reason.Kind() != outcome.Refused && !k.answer(holding, until, registry, authConfig) {
		if o.Reason.Kind() == outcome.Down && (ctx.Err() != nil || !time.Now().Before(until)) {
			o.Reason = outcome.OutOfTime
		} else {
			o.Reason = outcome.AnswerUnsent
		}
	}
	if end != nil {
		ending, cancel := context.WithDeadline(context.WithoutCancel(ctx), start.Add(budget.End))
		defer cancel()
		end(ending, &o)
	}
	return o
}

// answer hands the kubelet the entry for one registry, and reports whether it
// has all of it while the entry still holds.
func (k *KubeletCredentialProvider) answer(ctx context.Context, until time.Time, registry string, authConfig *credentialproviderV1.AuthConfig) bool {
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	response := &credentialproviderV1.CredentialProviderResponse{
		CacheKeyType:  credentialproviderV1.ImagePluginCacheKeyType,
		CacheDuration: &metaV1.Duration{Duration: 0 * time.Second},
		Auth:          map[string]credentialproviderV1.AuthConfig{registry: *authConfig},
	}
	response.APIVersion = credentialproviderV1.SchemeGroupVersion.String()
	response.Kind = "CredentialProviderResponse"
	return k.communicationInterface.WriteResponse(ctx, response) == nil
}

var registryName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$`)

// splitImage parts an image's name, which the kubelet gives in full and
// without a tag, into the registry and the rest.
func splitImage(imageName string) (registry, repository string, ok bool) {
	registry, repository, ok = strings.Cut(imageName, "/")
	return registry, repository, ok && repository != "" && registryName.MatchString(registry)
}
