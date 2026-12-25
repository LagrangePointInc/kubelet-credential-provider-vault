package credentialFetcher

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/outcome"
	credentialproviderV1 "k8s.io/kubelet/pkg/apis/credentialprovider/v1"
)

// Hub is Docker Hub's name in an image reference. Its logins are written
// under https://index.docker.io/v1/.
const (
	hub      = "docker.io"
	hubIndex = "index.docker.io"
)

// pick takes the entry for this image's registry out of a Docker login
// document. An entry's name is a registry, with or without https:// and a
// /v1/ or /v2/ behind it, and may go on with a path, which then must lead to
// the image. The longest path wins. The registry must be the same, letter for
// letter: a pattern like *.example.com matches nothing.
func pick(document, registry, repository string) (*credentialproviderV1.AuthConfig, outcome.Reason) {
	var d struct {
		Auths map[string]json.RawMessage `json:"auths"`
	}
	if json.Unmarshal([]byte(document), &d) != nil || d.Auths == nil {
		return nil, outcome.LoginUnusable
	}
	best, bestPath := "", ""
	for name := range d.Auths {
		host, path, ok := entryName(name)
		if !ok || host != canonical(registry) || !leadsTo(path, repository) {
			continue
		}
		if best == "" || len(path) > len(bestPath) || len(path) == len(bestPath) && name < best {
			best, bestPath = name, path
		}
	}
	if best == "" {
		return nil, outcome.LoginOtherRegistry
	}
	var e struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Auth     string `json:"auth"`
	}
	if json.Unmarshal(d.Auths[best], &e) != nil {
		return nil, outcome.LoginUnusable
	}
	if e.Auth != "" { // the user and the password in one; it goes before the two, as in the kubelet
		both, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(e.Auth, "="))
		user, password, ok := strings.Cut(string(both), ":")
		if err != nil || !ok {
			return nil, outcome.LoginUnusable
		}
		e.Username, e.Password = user, password
	}
	if e.Username == "" || e.Password == "" {
		return nil, outcome.LoginUnusable
	}
	return &credentialproviderV1.AuthConfig{Username: e.Username, Password: e.Password}, outcome.LoginServed
}

func canonical(registry string) string {
	if registry = strings.ToLower(registry); registry == hubIndex {
		return hub
	}
	return registry
}

func entryName(name string) (host, path string, ok bool) {
	if !strings.HasPrefix(name, "https://") && !strings.HasPrefix(name, "http://") {
		name = "https://" + name
	}
	u, err := url.Parse(name)
	if err != nil || u.Host == "" {
		return "", "", false
	}
	path = strings.Trim(u.Path, "/")
	for _, version := range []string{"v1", "v2"} {
		if path == version || strings.HasPrefix(path, version+"/") {
			path = strings.Trim(path[len(version):], "/")
			break
		}
	}
	return canonical(u.Host), path, true
}

func leadsTo(path, repository string) bool {
	return path == "" || path == repository || strings.HasPrefix(repository, path+"/")
}
