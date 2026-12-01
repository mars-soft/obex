//go:build android

package obexcore

import (
	"crypto/x509"
	"os"
	"path/filepath"
	"sync"
)

var (
	androidRootsOnce sync.Once
	androidRootsPool *x509.CertPool
)

func platformRootCAs() *x509.CertPool {
	androidRootsOnce.Do(func() {
		pool := x509.NewCertPool()
		loaded := 0
		for _, dir := range []string{
			"/apex/com.android.conscrypt/cacerts",
			"/system/etc/security/cacerts",
		} {
			entries, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, ent := range entries {
				if ent.IsDir() {
					continue
				}
				raw, err := os.ReadFile(filepath.Join(dir, ent.Name()))
				if err != nil {
					continue
				}
				if pool.AppendCertsFromPEM(raw) {
					loaded++
				} else if cert, err := x509.ParseCertificate(raw); err == nil {
					pool.AddCert(cert)
					loaded++
				}
			}
			if loaded > 0 {
				break
			}
		}
		if loaded > 0 {
			androidRootsPool = pool
		}
	})
	return androidRootsPool
}
