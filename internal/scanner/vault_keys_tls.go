package scanner

import (
	"context"
	"strings"
	"time"

	"github.com/mars-soft/obex/internal/inventory"
)

const maxDopplerCertProbesPerProject = 16

func hasEnvToken(upper, want string) bool {
	for _, tok := range strings.Split(upper, "_") {
		if tok == want {
			return true
		}
	}
	return false
}

func isTLSContextEnv(upper string) bool {
	return hasEnvToken(upper, "POSTGRES") ||
		hasEnvToken(upper, "PG") ||
		hasEnvToken(upper, "TLS") ||
		hasEnvToken(upper, "SSL") ||
		hasEnvToken(upper, "MTLS") ||
		hasEnvToken(upper, "SERVER") ||
		hasEnvToken(upper, "DB") ||
		hasEnvToken(upper, "CA")
}

func isTLSPEMCAEnv(upper string) bool {
	return strings.HasSuffix(upper, "_CA_PEM") ||
		strings.HasSuffix(upper, "_CA_CERT_PEM") ||
		strings.HasSuffix(upper, "_CA_CRT") ||
		upper == "CA_PEM" ||
		upper == "CA_CERT_PEM"
}

func isTLSPEMCertEnv(upper string) bool {
	return strings.HasSuffix(upper, "_CERT_PEM") && !isTLSPEMCAEnv(upper) && isTLSContextEnv(upper)
}

func isTLSPEMKeyEnv(upper string) bool {
	if !strings.HasSuffix(upper, "_KEY_PEM") {
		return false
	}
	return isTLSContextEnv(upper)
}

func isTLSPEMCAKeyEnv(upper string) bool {
	return strings.HasSuffix(upper, "_CA_KEY_PEM") || upper == "CA_KEY_PEM"
}

func upgradeDopplerTLSCertAssets(ctx context.Context, project, config string, secretNames map[string]any, items []inventory.Asset) {
	upperToOrig := make(map[string]string, len(secretNames))
	for k := range secretNames {
		upperToOrig[strings.ToUpper(strings.TrimSpace(k))] = k
	}
	certAlgCache := map[string]string{}
	probed := 0
	fetchCertAlg := func(envUpper string) (string, bool) {
		if cached, ok := certAlgCache[envUpper]; ok {
			return cached, cached != ""
		}
		if ctx.Err() != nil || probed >= maxDopplerCertProbesPerProject {
			return "", false
		}
		orig, ok := upperToOrig[envUpper]
		if !ok || orig == "" || strings.HasPrefix(orig, "-") {
			certAlgCache[envUpper] = ""
			return "", false
		}
		probed++
		raw, err := runProbeCmd(ctx, 2*time.Second, nil, "doppler", "secrets", "get", orig, "--project", project, "--config", config, "--plain")
		if err != nil {
			certAlgCache[envUpper] = ""
			return "", false
		}
		alg, ok := InspectPEMCertAlg(string(raw))
		if !ok {
			certAlgCache[envUpper] = ""
			return "", false
		}
		certAlgCache[envUpper] = alg
		return alg, true
	}

	upgradeTLSPEMAssets(items, fetchCertAlg)
}

func candidatePublicCertEnvs(envUpper string) []string {
	switch {
	case isTLSPEMCAEnv(envUpper), isTLSPEMCertEnv(envUpper):
		return []string{envUpper}
	case isTLSPEMCAKeyEnv(envUpper):
		base := strings.TrimSuffix(envUpper, "_CA_KEY_PEM")
		if envUpper == "CA_KEY_PEM" {
			return []string{"CA_PEM", "CA_CERT_PEM", "CA_CRT"}
		}
		return []string{base + "_CA_PEM", base + "_CA_CERT_PEM", base + "_CA_CRT"}
	case isTLSPEMKeyEnv(envUpper):
		var out []string
		if strings.HasSuffix(envUpper, "_PRIVATE_KEY_PEM") {
			out = append(out, strings.TrimSuffix(envUpper, "_PRIVATE_KEY_PEM")+"_CERT_PEM")
		}
		out = append(out, strings.TrimSuffix(envUpper, "_KEY_PEM")+"_CERT_PEM")
		return out
	default:
		return nil
	}
}

func upgradeTLSPEMAssets(items []inventory.Asset, inspectPublicCert func(envUpper string) (string, bool)) {
	for i := range items {
		if items[i].Slot != "sign.tls" && items[i].Slot != "sign.tls.ca" {
			continue
		}
		envUpper := strings.ToUpper(strings.TrimSpace(items[i].Metadata["env"]))
		if envUpper == "" {
			continue
		}
		var alg string
		for _, cand := range candidatePublicCertEnvs(envUpper) {
			if a, ok := inspectPublicCert(cand); ok && a != "" {
				alg = a
				break
			}
		}
		if alg == "" {
			continue
		}
		items[i].CurrentAlg = alg
		if items[i].Metadata != nil {
			items[i].Metadata["purpose"] = strings.Replace(items[i].Metadata["purpose"], "TLS PEM", "TLS PEM ("+alg+")", 1)
			if alg == "ECDSA-P384" || alg == "ECDSA-P521" {
				items[i].Metadata["impact"] = "CNSA 1.0 " + alg + " active; rotate before expiry or when ML-DSA TLS lands."
			}
		}
	}
}
