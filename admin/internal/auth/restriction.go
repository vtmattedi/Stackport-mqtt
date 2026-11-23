package auth

import (
	"fmt"
	"regexp"
	"strings"
)

// Restriction narrows what an authenticated caller may touch, on top of its scopes. The
// zero value restricts nothing, which is how every unrestricted token and federated user
// behaves.
//
// Prefix limits client usernames and role names: the caller sees and manages only names
// that start with it. TopicRoot limits the topic filters of the ACLs it adds or removes:
// they must lie under that root. The two are independent; a token that may edit roles
// should carry both, or it can still grant a prefixed role access to any topic.
type Restriction struct {
	Prefix    string
	TopicRoot string // normalised without a trailing '/', for example "nm"
}

var prefixPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)

// NewRestriction validates and normalises a prefix and a topic root. Either may be empty.
func NewRestriction(prefix, topics string) (Restriction, error) {
	r := Restriction{Prefix: prefix}
	if prefix != "" && !prefixPattern.MatchString(prefix) {
		return Restriction{}, fmt.Errorf("prefix must be 1-32 characters of A-Z, a-z, 0-9, '.', '_' or '-', starting with a letter or digit")
	}
	if topics != "" {
		root := strings.TrimSuffix(topics, "/")
		if err := validateRoot(root); err != nil {
			return Restriction{}, fmt.Errorf("topics %q: %w", topics, err)
		}
		r.TopicRoot = root
	}
	return r, nil
}

func validateRoot(root string) error {
	if root == "" || len(root) > 256 {
		return fmt.Errorf("must be a non-empty topic prefix such as nm/")
	}
	if strings.HasPrefix(root, "$") {
		return fmt.Errorf("must not start with '$'")
	}
	for _, level := range strings.Split(root, "/") {
		if level == "" {
			return fmt.Errorf("must not contain empty levels or start with '/'")
		}
		if strings.ContainsAny(level, "#+%") {
			return fmt.Errorf("must not contain wildcards or substitutions")
		}
		for _, c := range level {
			if c < 0x21 || c == 0x7f {
				return fmt.Errorf("must be printable without spaces")
			}
		}
	}
	return nil
}

// Active reports whether any restriction is set.
func (r Restriction) Active() bool { return r.Prefix != "" || r.TopicRoot != "" }

// NameAllowed reports whether a client username or role name is within the restriction.
func (r Restriction) NameAllowed(name string) bool {
	return r.Prefix == "" || strings.HasPrefix(name, r.Prefix)
}

// TopicAllowed reports whether a topic filter lies entirely under the topic root. The
// filter must start with "<root>/", so nothing at the root itself, no wildcard at or above
// the root, and no '$' topic can match; wildcards below the root cannot escape it.
func (r Restriction) TopicAllowed(filter string) bool {
	return r.TopicRoot == "" || strings.HasPrefix(filter, r.TopicRoot+"/")
}

func (r Restriction) String() string {
	var parts []string
	if r.Prefix != "" {
		parts = append(parts, "prefix="+r.Prefix)
	}
	if r.TopicRoot != "" {
		parts = append(parts, "topics="+r.TopicRoot+"/")
	}
	return strings.Join(parts, ",")
}
