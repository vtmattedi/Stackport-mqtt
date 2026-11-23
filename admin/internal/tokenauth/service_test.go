package tokenauth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/vtmattedi/stackport-mqtt/admin/internal/auth"
)

type recordingAuthorizer struct{ called int }

func (f *recordingAuthorizer) Require(_ string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.called++
		next.ServeHTTP(w, r.WithContext(auth.WithPrincipal(r.Context(), auth.Principal{Subject: "usr_fallback"})))
	})
}

func TestWithServiceTokens(t *testing.T) {
	const token = "mqa_service-token-dddddddddddddddddddd"
	entries, err := ParseEntries("nm-backend:" + Hash(token) + ":write:prefix=nm-,topics=nm/")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name         string
		header       string
		wantStatus   int
		wantSubject  string
		wantFallback int
	}{
		{"service token", "Bearer " + token, http.StatusOK, "token:nm-backend", 0},
		{"unknown service token stays local", "Bearer mqa_unknown-token-eeeeeeeeeeeeeeeeeeee", http.StatusUnauthorized, "", 0},
		{"federated token", "Bearer eyJhbGciOi.payload.sig", http.StatusOK, "usr_fallback", 1},
		{"no header", "", http.StatusOK, "usr_fallback", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fallback := &recordingAuthorizer{}
			var gotSubject string
			var gotRestriction auth.Restriction
			h := WithServiceTokens(entries, fallback).Require("mqtt.clients.read", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p, _ := auth.PrincipalFrom(r.Context())
				gotSubject, gotRestriction = p.Subject, p.Restriction
			}))
			req := httptest.NewRequest(http.MethodGet, "/v1/clients", nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus || gotSubject != tc.wantSubject || fallback.called != tc.wantFallback {
				t.Fatalf("status %d subject %q fallback %d; want %d %q %d",
					rec.Code, gotSubject, fallback.called, tc.wantStatus, tc.wantSubject, tc.wantFallback)
			}
			if tc.wantSubject == "token:nm-backend" && (gotRestriction.Prefix != "nm-" || gotRestriction.TopicRoot != "nm") {
				t.Fatalf("restriction not carried: %+v", gotRestriction)
			}
		})
	}

	if got := WithServiceTokens(nil, &recordingAuthorizer{}); got == nil {
		t.Fatal("nil entries must return the fallback")
	}
}
