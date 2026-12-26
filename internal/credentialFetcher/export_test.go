package credentialFetcher

import (
	"context"
	"net"
)

// SetDial puts a test's connections in place of the network's.
func (f *StoreCredentialFetcher) SetDial(dial func(ctx context.Context, network, address string) (net.Conn, error)) {
	f.dial = dial
}
