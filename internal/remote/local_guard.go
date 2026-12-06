package remote

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
)

const localSessionCookieName = "obex_local_session"

func (s *Server) SetLocalBindHost(addr string) {
	host := strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	s.stateMu.Lock()
	s.localBindHost = strings.ToLower(host)
	s.stateMu.Unlock()
}

func (s *Server) EnableLocalAuth() (string, error) {
	tokBuf := make([]byte, 32)
	if _, err := rand.Read(tokBuf); err != nil {
		return "", err
	}
	sessBuf := make([]byte, 32)
	if _, err := rand.Read(sessBuf); err != nil {
		return "", err
	}
	tok := base64.RawURLEncoding.EncodeToString(tokBuf)
	sess := base64.RawURLEncoding.EncodeToString(sessBuf)
	clear(tokBuf)
	clear(sessBuf)
	s.stateMu.Lock()
	s.localToken = tok
	s.localSession = sess
	s.stateMu.Unlock()
	return tok, nil
}

func (s *Server) isAllowedLocalHost(rawHost string) bool {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return false
	}
	if splitHost, _, err := net.SplitHostPort(h); err == nil {
		h = splitHost
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	switch h {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	s.stateMu.RLock()
	custom := s.localBindHost
	s.stateMu.RUnlock()
	return custom != "" && h == custom
}

func (s *Server) checkLocalAuth(r *http.Request) bool {
	s.stateMu.RLock()
	wantTok := s.localToken
	wantSess := s.localSession
	s.stateMu.RUnlock()
	if wantTok == "" {
		return true
	}
	if hdrTok := strings.TrimSpace(r.Header.Get("X-Obex-Local-Token")); hdrTok != "" {
		if subtle.ConstantTimeCompare([]byte(hdrTok), []byte(wantTok)) == 1 {
			return true
		}
	}
	if authHdr := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
		bearer := strings.TrimSpace(authHdr[7:])
		if subtle.ConstantTimeCompare([]byte(bearer), []byte(wantTok)) == 1 {
			return true
		}
	}
	if c, err := r.Cookie(localSessionCookieName); err == nil && wantSess != "" {
		if subtle.ConstantTimeCompare([]byte(c.Value), []byte(wantSess)) == 1 {
			return true
		}
	}
	return false
}

func (s *Server) wrapLocalHandler(inner http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAllowedLocalHost(r.Host) {
			writeErr(w, http.StatusForbidden, "non-loopback Host header blocked")
			return
		}
		if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeErr(w, http.StatusForbidden, "cross-site request blocked")
				return
			}
		}
		if r.Method == http.MethodGet && r.URL.Path == "/" {
			if qTok := strings.TrimSpace(r.URL.Query().Get("token")); qTok != "" {
				s.stateMu.RLock()
				wantTok := s.localToken
				wantSess := s.localSession
				s.stateMu.RUnlock()
				if wantTok != "" && subtle.ConstantTimeCompare([]byte(qTok), []byte(wantTok)) == 1 {
					http.SetCookie(w, &http.Cookie{
						Name:     localSessionCookieName,
						Value:    wantSess,
						Path:     "/",
						HttpOnly: true,
						SameSite: http.SameSiteStrictMode,
					})
					http.Redirect(w, r, "/", http.StatusSeeOther)
					return
				}
				writeErr(w, http.StatusUnauthorized, "invalid local UI token")
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && !s.checkLocalAuth(r) {
			writeErr(w, http.StatusUnauthorized, "local session token required — open the tokenized URL printed by obex serve")
			return
		}
		inner.ServeHTTP(w, r)
	})
}

func validateLocalMutation(r *http.Request) error {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return nil
	}
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return errors.New("cross-site request blocked")
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			return errors.New("cross-origin request blocked")
		}
	}
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return errors.New("application/json Content-Type required")
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil || !strings.EqualFold(mt, "application/json") {
		return errors.New("application/json Content-Type required")
	}
	return nil
}
