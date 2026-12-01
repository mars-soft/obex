package remote

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type TokenStore struct {
	mu   sync.Mutex
	path string
	data map[string]string
}

func OpenTokenStore(stateDir string) *TokenStore {
	ts := &TokenStore{
		path: filepath.Join(stateDir, "broker-tokens.json"),
		data: map[string]string{},
	}
	raw, err := os.ReadFile(ts.path)
	if err == nil {
		_ = json.Unmarshal(raw, &ts.data)
		for envVar, val := range ts.data {
			if envVar != "" && val != "" && os.Getenv(envVar) == "" {
				_ = os.Setenv(envVar, val)
			}
		}
	}
	return ts
}

func (ts *TokenStore) Set(envVar, token string) error {
	envVar = strings.TrimSpace(envVar)
	token = strings.TrimSpace(token)
	if envVar == "" || token == "" {
		return nil
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.data[envVar] = token
	_ = os.Setenv(envVar, token)
	if err := os.MkdirAll(filepath.Dir(ts.path), 0o700); err != nil {
		return err
	}
	_ = os.Chmod(filepath.Dir(ts.path), 0o700)
	raw, err := json.MarshalIndent(ts.data, "", "  ")
	if err != nil {
		return err
	}
	tmp := ts.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, ts.path); err != nil {
		return err
	}
	return os.Chmod(ts.path, 0o600)
}

func (ts *TokenStore) SetEnvTemporary(envVar, token string) (prev string) {
	envVar = strings.TrimSpace(envVar)
	if envVar == "" {
		return ""
	}
	prev = os.Getenv(envVar)
	if strings.TrimSpace(token) != "" {
		_ = os.Setenv(envVar, strings.TrimSpace(token))
	}
	return prev
}

func (ts *TokenStore) RestoreEnv(envVar, prev string) {
	envVar = strings.TrimSpace(envVar)
	if envVar == "" {
		return
	}
	if prev == "" {
		_ = os.Unsetenv(envVar)
	} else {
		_ = os.Setenv(envVar, prev)
	}
}
