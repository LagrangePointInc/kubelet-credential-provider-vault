package credentialFetcher

import (
	"testing"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/outcome"
)

// The longest path wins, in whatever order the entries are looked at. Go
// changes that order from run to run, so one try would show little.
func TestLongestPath(t *testing.T) {
	document := `{"auths":{"r.example.com":{"auth":"eDp4"},"r.example.com/a":{"auth":"eDp4"},"https://r.example.com/v2/a/b/c":{"auth":"eTp5"},"r.example.com/a/b":{"auth":"eDp4"}}}`
	for range 50 {
		if auth, reason := pick(document, "r.example.com", "a/b/c"); reason != outcome.LoginServed || auth.Username != "y" {
			t.Fatalf("not the entry with the longest path (%s)", reason.Name())
		}
	}
}
