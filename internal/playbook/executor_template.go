package playbook

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

type interpMode int

const (
	modePlain interpMode = iota
	modeJSON
	modeURL
)

func interpolate(s string, vars, outputs map[string]string, mode interpMode) (string, error) {
	if s == "" {
		return "", nil
	}
	var missing []string
	res := templateExprRe.ReplaceAllStringFunc(s, func(match string) string {
		m := templateExprRe.FindStringSubmatch(match)
		if len(m) != 2 {
			return match
		}
		key := m[1]
		var val string
		var ok bool
		switch {
		case strings.HasPrefix(key, "vars."):
			val, ok = vars[strings.TrimPrefix(key, "vars.")]
		case strings.HasPrefix(key, "outputs."):
			val, ok = outputs[strings.TrimPrefix(key, "outputs.")]
		}
		if !ok {
			missing = append(missing, key)
			return ""
		}
		switch mode {
		case modeJSON:
			b, _ := json.Marshal(val)
			if len(b) >= 2 {
				return string(b[1 : len(b)-1])
			}
		case modeURL:
			return strings.ReplaceAll(url.QueryEscape(val), "+", "%20")
		}
		return val
	})
	if len(missing) > 0 {
		return "", fmt.Errorf("unresolved template variables: %s", strings.Join(missing, ", "))
	}
	return res, nil
}

func extractField(body []byte, expr string) (string, bool) {
	expr = strings.TrimSpace(expr)
	if strings.HasPrefix(expr, "xml:") {
		tag := regexp.QuoteMeta(strings.TrimPrefix(expr, "xml:"))
		re := regexp.MustCompile(`<` + tag + `>([^<]+)</` + tag + `>`)
		m := re.FindSubmatch(body)
		if len(m) == 2 {
			return strings.TrimSpace(string(m[1])), true
		}
		return "", false
	}
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", false
	}
	cur := doc
	for _, part := range strings.Split(expr, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		next, exists := m[part]
		if !exists {
			return "", false
		}
		cur = next
	}
	switch v := cur.(type) {
	case string:
		return v, v != ""
	case float64:
		return fmt.Sprintf("%.0f", v), true
	default:
		b, err := json.Marshal(v)
		return string(b), err == nil && len(b) > 0
	}
}

func generateSecretValue(spec *GenerateSpec) (string, error) {
	if spec == nil {
		return "", errors.New("invalid generate spec")
	}
	minBytes, maxBytes := 16, 128
	if strings.EqualFold(spec.Kind, "version-tag") {
		minBytes, maxBytes = 4, 16
	}
	if spec.Bytes < minBytes || spec.Bytes > maxBytes {
		return "", fmt.Errorf("invalid generate.bytes %d", spec.Bytes)
	}
	buf := make([]byte, spec.Bytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	switch strings.ToLower(spec.Encoding) {
	case "base64url":
		return spec.Prefix + base64.RawURLEncoding.EncodeToString(buf), nil
	case "base64":
		return spec.Prefix + base64.StdEncoding.EncodeToString(buf), nil
	default:
		return spec.Prefix + hex.EncodeToString(buf), nil
	}
}

func scrubSecrets(msg string, secrets []string) string {
	out := msg
	for _, s := range secrets {
		if len(s) >= 8 {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
		}
	}
	return out
}
