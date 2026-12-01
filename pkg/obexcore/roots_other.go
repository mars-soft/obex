//go:build !android

package obexcore

import "crypto/x509"

func platformRootCAs() *x509.CertPool {
	return nil
}
