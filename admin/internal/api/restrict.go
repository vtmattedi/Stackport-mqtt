package api

import (
	"net/http"

	"github.com/vtmattedi/stackport-mqtt/admin/internal/auth"
)

// A token may carry a restriction (see auth.Restriction): a name prefix for clients and
// roles, and a topic root for ACLs. The helpers below apply it the same way on every route.
//
// Names outside the prefix do not exist as far as the caller can tell: reading, changing or
// deleting them answers 404 not_found, the same as a missing name, so a restricted token
// cannot probe for other services' users or roles. Creating or assigning outside the prefix
// is an explicit request for something the token may not do, and answers 403 forbidden_name.
// ACL topics outside the root answer 403 forbidden_topic.

func restrictionOf(r *http.Request) auth.Restriction {
	p, _ := auth.PrincipalFrom(r.Context())
	return p.Restriction
}

// hidden answers 404 for a name outside the caller's prefix.
func hidden(w http.ResponseWriter, r *http.Request, name string) bool {
	if restrictionOf(r).NameAllowed(name) {
		return false
	}
	writeError(w, http.StatusNotFound, "not_found")
	return true
}

// forbiddenName answers 403 forbidden_name for a name outside the caller's prefix that the
// caller tried to create or assign.
func forbiddenName(w http.ResponseWriter, r *http.Request, name string) bool {
	if restrictionOf(r).NameAllowed(name) {
		return false
	}
	audit(r, "restricted", name, "refused forbidden_name")
	writeError(w, http.StatusForbidden, "forbidden_name")
	return true
}

// forbiddenTopic answers 403 forbidden_topic for an ACL topic outside the caller's root.
func forbiddenTopic(w http.ResponseWriter, r *http.Request, topic string) bool {
	if restrictionOf(r).TopicAllowed(topic) {
		return false
	}
	audit(r, "restricted", topic, "refused forbidden_topic")
	writeError(w, http.StatusForbidden, "forbidden_topic")
	return true
}

// visibleRoles drops role names outside the caller's prefix.
func visibleRoles(r *http.Request, roles []string) []string {
	res := restrictionOf(r)
	if res.Prefix == "" {
		return roles
	}
	out := make([]string, 0, len(roles))
	for _, role := range roles {
		if res.NameAllowed(role) {
			out = append(out, role)
		}
	}
	return out
}
