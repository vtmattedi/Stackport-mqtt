package auth

import "testing"

func TestNewRestrictionNormalisesAndValidates(t *testing.T) {
	r, err := NewRestriction("nm-", "nm/")
	if err != nil || r.Prefix != "nm-" || r.TopicRoot != "nm" {
		t.Fatalf("%+v %v", r, err)
	}
	if r2, _ := NewRestriction("nm-", "nm"); r2.TopicRoot != "nm" {
		t.Errorf("a root without a trailing slash is the same root: %+v", r2)
	}
	if z, err := NewRestriction("", ""); err != nil || z.Active() {
		t.Errorf("empty restriction must be inactive: %+v %v", z, err)
	}
	for _, topics := range []string{"#", "+/x", "nm/#", "nm/+", "$SYS", "$CONTROL/x", "/nm", "nm//x", "/", "a b/", "nm/%c"} {
		if _, err := NewRestriction("", topics); err == nil {
			t.Errorf("topic root %q must be rejected", topics)
		}
	}
	for _, prefix := range []string{"-x", ".x", "a b", "a/b", "a:b", "a,b", "a#"} {
		if _, err := NewRestriction(prefix, ""); err == nil {
			t.Errorf("prefix %q must be rejected", prefix)
		}
	}
}

func TestRestrictionMatching(t *testing.T) {
	r, _ := NewRestriction("nm-", "nm/")
	names := map[string]bool{"nm-a": true, "nm-": true, "nm": false, "nmnw": false, "xnm-a": false, "NM-a": false, "": false}
	for name, want := range names {
		if got := r.NameAllowed(name); got != want {
			t.Errorf("NameAllowed(%q) = %v", name, got)
		}
	}
	topics := map[string]bool{
		"nm/ns1/#": true, "nm/#": true, "nm/+/status": true, "nm/ns1/dev/1": true, "nm/": true,
		"#": false, "+/ns1": false, "+/#": false, "nm": false, "nmx/ns1": false, "nm#": false,
		"$SYS/#": false, "$CONTROL/dynamic-security/v1": false, "/nm/x": false, "other/nm/x": false,
	}
	for topic, want := range topics {
		if got := r.TopicAllowed(topic); got != want {
			t.Errorf("TopicAllowed(%q) = %v", topic, got)
		}
	}
	var none Restriction
	if !none.NameAllowed("anything") || !none.TopicAllowed("#") || none.Active() {
		t.Error("the zero restriction must allow everything")
	}
}
