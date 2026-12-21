package auth

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var testKey = base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

type refuse struct{}

func (refuse) Require(string, http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
}

func TestParseAdminKey(t *testing.T) {
	for _, spelling := range []string{testKey, testKey + "=", `"` + testKey + `="`, " " + testKey + " "} {
		if key, err := ParseAdminKey(spelling); err != nil || key != testKey {
			t.Errorf("%q: got %q, %v", spelling, key, err)
		}
	}
	for _, bad := range []string{"change-me", testKey[:42], testKey + "A", strings.Repeat("!", 43)} {
		if _, err := ParseAdminKey(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func TestWebAdminKey(t *testing.T) {
	var seen Principal
	handler := WebAdmin(testKey, []string{"a"}, refuse{}).Require("a", http.HandlerFunc(
		func(_ http.ResponseWriter, r *http.Request) { seen, _ = PrincipalFrom(r.Context()) }))
	call := func(operator string, authorization ...string) int {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		for _, value := range authorization {
			r.Header.Add("Authorization", value)
		}
		r.Header.Set(operatorHeader, operator)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}

	if code := call("sub-1", "Bearer "+testKey); code != http.StatusOK || seen.Subject != "web-admin:sub-1" {
		t.Fatalf("got %d %+v", code, seen)
	}
	if call("not a name", "Bearer "+testKey); seen.Subject != "web-admin:unknown" {
		t.Fatalf("got %q", seen.Subject)
	}
	for _, refused := range [][]string{nil, {"Bearer wrong"}, {testKey}, {"Bearer " + testKey, "Bearer " + testKey}} {
		if code := call("sub-1", refused...); code != http.StatusUnauthorized {
			t.Errorf("%v: got %d", refused, code)
		}
	}
}
