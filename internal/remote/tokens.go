package remote

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type TokenStore struct {
	mu   sync.Mutex
	data map[string]string
}

func OpenTokenStore(stateDir string) *TokenStore {
	if stateDir != "" {
		_ = os.Remove(filepath.Join(stateDir, "broker-tokens.json"))
		_ = os.Remove(filepath.Join(stateDir, "broker-tokens.json.tmp"))
	}
	return &TokenStore{
		data: map[string]string{},
	}
}

func (ts *TokenStore) Set(envVar, token string) error {
	envVar = strings.TrimSpace(envVar)
	token = strings.TrimSpace(token)
	if envVar == "" || token == "" {
		return nil
	}
	ts.mu.Lock()
	ts.data[envVar] = token
	ts.mu.Unlock()
	return nil
}

func (ts *TokenStore) ApplySessionEnv() map[string]string {
	ts.mu.Lock()
	snapshot := make(map[string]string, len(ts.data))
	for k, v := range ts.data {
		snapshot[k] = v
	}
	ts.mu.Unlock()

	prev := make(map[string]string, len(snapshot))
	for envVar, val := range snapshot {
		if envVar == "" || val == "" {
			continue
		}
		cur := os.Getenv(envVar)
		if cur == "" {
			prev[envVar] = ""
			_ = os.Setenv(envVar, val)
		}
	}
	return prev
}

func (ts *TokenStore) RestoreSessionEnv(prev map[string]string) {
	for envVar, val := range prev {
		ts.RestoreEnv(envVar, val)
	}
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
