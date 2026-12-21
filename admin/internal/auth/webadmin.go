package auth

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

// The header MW Web Admin uses to say which signed-in person is acting, for the audit log.
const operatorHeader = "X-MW-Operator"

var operatorName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

// ParseAdminKey reads ADMIN_API_KEY: 32 bytes in base64url. Quotes, padding and the
// standard base64 alphabet spell the same bytes, so they are accepted.
func ParseAdminKey(value string) (string, error) {
	key := strings.TrimRight(strings.Trim(strings.TrimSpace(value), `"'`), "=")
	key = strings.NewReplacer("+", "-", "/", "_").Replace(key)
	raw, err := base64.RawURLEncoding.Strict().DecodeString(key)
	if err != nil || len(raw) != 32 || len(key) != base64.RawURLEncoding.EncodedLen(32) {
		return "", errors.New("ADMIN_API_KEY must be 32 random bytes in base64url (43 characters)")
	}
	return key, nil
}

// WebAdmin lets MW Web Admin in with its shared key. It signs people in itself, so the key
// holds every scope given here. Any other bearer token goes to fallback.
func WebAdmin(key string, scopes []string, fallback Authorizer) Authorizer {
	return &webAdmin{key: []byte(key), scopes: scopes, fallback: fallback}
}

type webAdmin struct {
	key      []byte
	scopes   []string
	fallback Authorizer
}

func (a *webAdmin) Require(requiredScope string, next http.Handler) http.Handler {
	other := a.fallback.Require(requiredScope, next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		values := r.Header.Values("Authorization")
		var presented string
		if len(values) == 1 {
			if token, found := strings.CutPrefix(values[0], "Bearer "); found {
				presented = token
			}
		}
		if subtle.ConstantTimeCompare([]byte(presented), a.key) != 1 {
			other.ServeHTTP(w, r)
			return
		}
		operator := r.Header.Get(operatorHeader)
		if !operatorName.MatchString(operator) {
			operator = "unknown"
		}
		principal := Principal{Subject: "web-admin:" + operator, Scopes: append([]string(nil), a.scopes...)}
		next.ServeHTTP(w, r.WithContext(WithPrincipal(r.Context(), principal)))
	})
}
