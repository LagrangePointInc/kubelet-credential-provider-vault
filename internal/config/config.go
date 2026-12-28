// Package config reads the program's one settings file.
//
// Every setting is needed and no other is taken. A refusal names the setting
// and never its value.
package config

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"

	"github.com/simonostendorf/kubelet-credential-provider-vault/internal/outcome"
)

const (
	maxFile = 1 << 20
	// maxAddresses for each service: with more, the last could not be reached
	// in the time there is.
	maxAddresses = 3
)

// Configuration is the settings file, checked.
type Configuration struct {
	Identity  IdentityConfiguration
	Store     StoreConfiguration
	Roots     *x509.CertPool // the only certificate authorities trusted, for both services
	LogSocket string
}

// IdentityConfiguration is the service that trades the app's cluster token.
type IdentityConfiguration struct {
	ConnectTo     []string // the addresses connected to, in the order to try them
	TokenEndpoint string   // the URL asked for, whose host every address's certificate must name
}

// StoreConfiguration is the store that holds the registry logins.
type StoreConfiguration struct {
	ConnectTo   []string // the addresses connected to, in the order to try them
	URL         string   // https and the host that every address's certificate must name, without a path
	Namespace   string   // sent with every request
	SignInMount string
	SignInRole  string
	LoginsMount string // a key-value mount, version 2
	LoginsField string // the field that holds the Docker login document
}

var (
	placeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*(/[A-Za-z0-9][A-Za-z0-9_-]*)*$`)
	fieldName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
)

// New reads and checks the file. The Setting says what was refused; it is the
// zero value when nothing was.
func New(path string) (*Configuration, outcome.Setting) {
	if !filepath.IsAbs(path) {
		return nil, outcome.File
	}
	raw, ok := readFile(path)
	if !ok {
		return nil, outcome.File
	}
	cfg := &Configuration{}
	var ca string
	bad := object(raw, map[string]part{
		"identity": {outcome.Identity, func(raw json.RawMessage) outcome.Setting {
			return object(raw, map[string]part{
				"connect_to":     addresses(outcome.IdentityConnectTo, &cfg.Identity.ConnectTo),
				"token_endpoint": text(outcome.IdentityEndpoint, &cfg.Identity.TokenEndpoint, isEndpoint),
			})
		}},
		"store": {outcome.Store, func(raw json.RawMessage) outcome.Setting {
			return object(raw, map[string]part{
				"connect_to":    addresses(outcome.StoreConnectTo, &cfg.Store.ConnectTo),
				"url":           text(outcome.StoreURL, &cfg.Store.URL, isBase),
				"namespace":     text(outcome.StoreNamespace, &cfg.Store.Namespace, placeName.MatchString),
				"sign_in_mount": text(outcome.StoreSignInMount, &cfg.Store.SignInMount, placeName.MatchString),
				"sign_in_role":  text(outcome.StoreSignInRole, &cfg.Store.SignInRole, fieldName.MatchString),
				"logins_mount":  text(outcome.StoreLoginsMount, &cfg.Store.LoginsMount, placeName.MatchString),
				"logins_field":  text(outcome.StoreLoginsField, &cfg.Store.LoginsField, fieldName.MatchString),
			})
		}},
		"ca_file":    text(outcome.CAFile, &ca, filepath.IsAbs),
		"log_socket": text(outcome.LogSocket, &cfg.LogSocket, filepath.IsAbs),
	})
	if bad != (outcome.Setting{}) {
		return nil, bad
	}
	if cfg.Roots, ok = roots(ca); !ok {
		return nil, outcome.CAFile
	}
	return cfg, outcome.Setting{}
}

func readFile(path string) ([]byte, bool) {
	f, err := os.Open(path) //gosec:disable G304
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	return raw, err == nil && len(raw) <= maxFile
}

// part is one name in an object: what to call it when it is missing, and how
// to read its value.
type part struct {
	name outcome.Setting
	read func(json.RawMessage) outcome.Setting
}

// object reads a JSON object that must hold exactly the named parts, each
// once and spelled exactly so. encoding/json alone would let a repeated name
// win and take any capitals.
func object(raw []byte, parts map[string]part) outcome.Setting {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return outcome.File
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		name, isName := t.(string)
		if err != nil || !isName || seen[name] {
			return outcome.File
		}
		seen[name] = true
		var value json.RawMessage
		if dec.Decode(&value) != nil {
			return outcome.File
		}
		p, known := parts[name]
		if !known {
			return outcome.Unknown
		}
		if bad := p.read(value); bad != (outcome.Setting{}) {
			return bad
		}
	}
	if _, err := dec.Token(); err != nil {
		return outcome.File
	}
	if _, err := dec.Token(); err != io.EOF {
		return outcome.File
	}
	missing := outcome.Setting{}
	for name, p := range parts {
		if !seen[name] && (missing == (outcome.Setting{}) || p.name.Name() < missing.Name()) {
			missing = p.name
		}
	}
	return missing
}

func text(name outcome.Setting, to *string, good func(string) bool) part {
	return part{name, func(raw json.RawMessage) outcome.Setting {
		if json.Unmarshal(raw, to) != nil || *to == "" || !good(*to) {
			return name
		}
		return outcome.Setting{}
	}}
}

// addresses takes a list of one to maxAddresses addresses, each of them once.
// There is one form only: a single address stands in a list too.
func addresses(name outcome.Setting, to *[]string) part {
	return part{name, func(raw json.RawMessage) outcome.Setting {
		if json.Unmarshal(raw, to) != nil || len(*to) == 0 || len(*to) > maxAddresses {
			return name
		}
		seen := map[netip.AddrPort]bool{}
		for _, s := range *to {
			a, ok := address(s)
			if !ok || seen[a] {
				return name
			}
			seen[a] = true
		}
		return outcome.Setting{}
	}}
}

// address takes an IP address and a port: a name would have to be looked up
// at a third place.
func address(s string) (netip.AddrPort, bool) {
	a, err := netip.ParseAddrPort(s)
	a = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
	return a, err == nil && a.Port() != 0 && !a.Addr().IsUnspecified() && !a.Addr().IsMulticast()
}

func isURL(s string) (*url.URL, bool) {
	u, err := url.Parse(s)
	return u, err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == ""
}

func isEndpoint(s string) bool {
	u, ok := isURL(s)
	return ok && len(u.Path) > 1
}

func isBase(s string) bool {
	u, ok := isURL(s)
	return ok && u.Path == ""
}

// roots takes a file of certificates and nothing else.
func roots(path string) (*x509.CertPool, bool) {
	rest, ok := readFile(path)
	if !ok {
		return nil, false
	}
	pool, n := x509.NewCertPool(), 0
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return pool, n > 0 && len(bytes.TrimSpace(rest)) == 0
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if block.Type != "CERTIFICATE" || err != nil {
			return nil, false
		}
		pool.AddCert(cert)
		n++
	}
}
