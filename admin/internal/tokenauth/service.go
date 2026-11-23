package tokenauth

import (
	"net/http"
	"strings"

	"github.com/vtmattedi/stackport-mqtt/admin/internal/auth"
)

// WithServiceTokens lets static service tokens sit next to another authentication mode.
// A bearer token that starts with Prefix is checked only against entries and is never
// passed to fallback, so a service token cannot leak to an identity provider's
// introspection endpoint. Every other request goes to fallback unchanged. With no entries,
// fallback is returned as it is.
func WithServiceTokens(entries []Entry, fallback auth.Authorizer) auth.Authorizer {
	if len(entries) == 0 {
		return fallback
	}
	return &serviceFirst{tokens: New(entries), fallback: fallback}
}

type serviceFirst struct {
	tokens   *Authenticator
	fallback auth.Authorizer
}

func (s *serviceFirst) Require(requiredScope string, next http.Handler) http.Handler {
	viaToken := s.tokens.Require(requiredScope, next)
	viaFallback := s.fallback.Require(requiredScope, next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isServiceToken(r) {
			viaToken.ServeHTTP(w, r)
			return
		}
		viaFallback.ServeHTTP(w, r)
	})
}

// isServiceToken reports whether the request carries exactly one bearer token with the
// service prefix. Anything malformed falls through to the other mode, which rejects it.
func isServiceToken(r *http.Request) bool {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return false
	}
	parts := strings.Fields(values[0])
	return len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") && strings.HasPrefix(parts[1], Prefix)
}
