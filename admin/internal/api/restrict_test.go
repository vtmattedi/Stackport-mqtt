package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/vtmattedi/stackport-mqtt/admin/internal/tokenauth"
)

const (
	nmToken   = "mqa_nm-backend-token-dddddddddddddddd"
	openToken = "mqa_open-token-eeeeeeeeeeeeeeeeeeeeee"
)

// restrictedServer has a NightMare-style token (prefix nm-, topics nm/) and an unrestricted
// token with the same scopes, over a broker shared with a non-NightMare service.
func restrictedServer(t *testing.T) (http.Handler, *fakeBroker) {
	t.Helper()
	b := &fakeBroker{}
	b.fn = func(cmd map[string]any) (json.RawMessage, error) {
		switch cmd["command"] {
		case "listRoles":
			return json.RawMessage(`{"roles":[
				{"rolename":"admin","acls":[]},{"rolename":"nmnw","acls":[]},{"rolename":"billing","acls":[]},
				{"rolename":"nm-ns1","acls":[{"acltype":"publishClientSend","topic":"nm/ns1/#","allow":true,"priority":0}]}]}`), nil
		case "listClients":
			return json.RawMessage(`{"clients":[
				{"username":"nm-dev1","roles":[{"rolename":"nm-ns1"},{"rolename":"nmnw"}]},
				{"username":"billing-app","roles":[{"rolename":"billing"}]}]}`), nil
		case "getRole":
			return json.RawMessage(`{"role":{"rolename":"` + cmd["rolename"].(string) + `","acls":[]}}`), nil
		case "getClient":
			return json.RawMessage(`{"client":{"username":"` + cmd["username"].(string) + `","roles":[{"rolename":"nm-ns1"},{"rolename":"nmnw"}]}}`), nil
		}
		return nil, nil
	}
	spec := "mqtt.clients.read+mqtt.clients.write+mqtt.credentials.rotate+mqtt.clients.delete+mqtt.roles.read+mqtt.roles.write+mqtt.roles.delete+mqtt.server.read"
	entries := strings.Join([]string{
		tokenauth.FormatEntry("nmb", tokenauth.Hash(nmToken), spec, "", "prefix=nm-,topics=nm/"),
		tokenauth.FormatEntry("open", tokenauth.Hash(openToken), spec, ""),
	}, ";")
	parsed, err := tokenauth.ParseEntries(entries)
	if err != nil {
		t.Fatal(err)
	}
	return New(Options{Broker: b, Stats: fakeStats{}, Auth: tokenauth.New(parsed), ProtectedUsers: []string{"mqtt-admin"}}), b
}

// wrote reports whether any command other than a read reached the broker.
func (f *fakeBroker) wrote() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.commands {
		switch c["command"] {
		case "listClients", "listRoles", "getClient", "getRole":
		default:
			return true
		}
	}
	return false
}

func TestRestrictedTokenListsOnlyItsOwnNames(t *testing.T) {
	h, _ := restrictedServer(t)

	var clients struct{ Clients []clientDTO }
	rec := do(h, "GET", "/admin/api/clients", nmToken, "")
	_ = json.Unmarshal(rec.Body.Bytes(), &clients)
	if rec.Code != 200 || len(clients.Clients) != 1 || clients.Clients[0].Username != "nm-dev1" {
		t.Fatalf("clients: %d %s", rec.Code, rec.Body)
	}
	if strings.Join(clients.Clients[0].Roles, ",") != "nm-ns1" {
		t.Errorf("roles outside the prefix must not be shown: %v", clients.Clients[0].Roles)
	}

	var roles struct {
		Roles      []roleDTO
		Assignable []string
	}
	rec = do(h, "GET", "/admin/api/roles", nmToken, "")
	_ = json.Unmarshal(rec.Body.Bytes(), &roles)
	if len(roles.Roles) != 1 || roles.Roles[0].Name != "nm-ns1" || strings.Join(roles.Assignable, ",") != "nm-ns1" {
		t.Fatalf("roles: %s", rec.Body)
	}
	if roles.Roles[0].ClientCount != 1 {
		t.Errorf("client count should only count visible clients: %+v", roles.Roles[0])
	}

	// The unrestricted token still sees everything.
	rec = do(h, "GET", "/admin/api/clients", openToken, "")
	_ = json.Unmarshal(rec.Body.Bytes(), &clients)
	if len(clients.Clients) != 2 || len(clients.Clients[0].Roles) != 2 {
		t.Errorf("an unrestricted token must behave as before: %s", rec.Body)
	}
	rec = do(h, "GET", "/admin/api/roles", openToken, "")
	_ = json.Unmarshal(rec.Body.Bytes(), &roles)
	if len(roles.Roles) != 4 {
		t.Errorf("unrestricted roles: %s", rec.Body)
	}
}

func TestRestrictedTokenSeesNoNamesOutsideThePrefix(t *testing.T) {
	h, b := restrictedServer(t)
	routes := []struct{ method, path, body string }{
		{"GET", "/admin/api/clients/billing-app", ""},
		{"POST", "/admin/api/clients/billing-app/disable", ""},
		{"POST", "/admin/api/clients/billing-app/enable", ""},
		{"POST", "/admin/api/clients/billing-app/password", ""},
		{"DELETE", "/admin/api/clients/billing-app", ""},
		{"GET", "/admin/api/roles/billing", ""},
		{"DELETE", "/admin/api/roles/billing?force=true", ""},
		{"DELETE", "/admin/api/roles/nmnw", ""},
		{"POST", "/admin/api/roles/billing/acls", `{"type":"publishClientSend","topic":"nm/x"}`},
		{"POST", "/admin/api/roles/billing/acls/remove", `{"type":"publishClientSend","topic":"nm/x"}`},
		{"PUT", "/admin/api/clients/billing-app/roles/nm-ns1", ""},
		{"DELETE", "/admin/api/clients/billing-app/roles/nm-ns1", ""},
		{"PUT", "/admin/api/clients/mqtt-admin/roles/nm-ns1", ""},
	}
	for _, r := range routes {
		rec := do(h, r.method, r.path, nmToken, r.body)
		if rec.Code != 404 || !strings.Contains(rec.Body.String(), "not_found") {
			t.Errorf("%s %s: %d %s (must look like a missing name)", r.method, r.path, rec.Code, rec.Body)
		}
	}
	if b.wrote() {
		t.Fatalf("nothing outside the prefix may reach the broker: %v", b.commands)
	}
	// The unrestricted token is not hidden from anything.
	if rec := do(h, "GET", "/admin/api/clients/billing-app", openToken, ""); rec.Code != 200 {
		t.Errorf("unrestricted get: %d", rec.Code)
	}
}

func TestRestrictedTokenCannotCreateOrAssignOutsideThePrefix(t *testing.T) {
	h, b := restrictedServer(t)
	cases := []struct{ method, path, body string }{
		{"POST", "/admin/api/clients", `{"username":"billing-x","role":"nm-ns1"}`},
		{"POST", "/admin/api/clients", `{"username":"nm-x","role":"nmnw"}`},
		{"POST", "/admin/api/clients", `{"username":"nm-x","role":"billing"}`},
		{"POST", "/admin/api/roles", `{"name":"billing2"}`},
		{"POST", "/admin/api/roles", `{"name":"nmnw2"}`},
		{"PUT", "/admin/api/clients/nm-dev1/roles/nmnw", ""},
		{"PUT", "/admin/api/clients/nm-dev1/roles/billing", ""},
		{"DELETE", "/admin/api/clients/nm-dev1/roles/nmnw", ""},
	}
	for _, c := range cases {
		rec := do(h, c.method, c.path, nmToken, c.body)
		if rec.Code != 403 || !strings.Contains(rec.Body.String(), "forbidden_name") {
			t.Errorf("%s %s %s: %d %s", c.method, c.path, c.body, rec.Code, rec.Body)
		}
	}
	if b.wrote() {
		t.Fatalf("refused requests must not reach the broker: %v", b.commands)
	}
}

// With no role named, the default role is picked from the assignable roles; a restricted
// token must not end up with a role outside its prefix that way.
func TestRestrictedTokenDefaultRoleOutsideThePrefixIsRefused(t *testing.T) {
	h, b := restrictedServer(t)
	srv := New(Options{
		Broker: b, Stats: fakeStats{}, DefaultRole: "nmnw",
		Auth: func() *tokenauth.Authenticator {
			e, _ := tokenauth.ParseEntries("nmb:" + tokenauth.Hash(nmToken) + ":mqtt.clients.write:prefix=nm-")
			return tokenauth.New(e)
		}(),
	})
	_ = h
	rec := do(srv, "POST", "/admin/api/clients", nmToken, `{"username":"nm-x"}`)
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "forbidden_name") || b.wrote() {
		t.Fatalf("%d %s %v", rec.Code, rec.Body, b.commands)
	}
}

func TestRestrictedTokenWorksInsideItsScope(t *testing.T) {
	h, b := restrictedServer(t)
	ok := []struct {
		method, path, body string
		code               int
	}{
		{"POST", "/admin/api/roles", `{"name":"nm-ns2","acls":[{"type":"publishClientSend","topic":"nm/ns2/#"},{"type":"subscribePattern","topic":"nm/ns2/#"}]}`, 201},
		{"POST", "/admin/api/clients", `{"username":"nm-dev2","role":"nm-ns2"}`, 201},
		{"GET", "/admin/api/clients/nm-dev1", "", 200},
		{"POST", "/admin/api/clients/nm-dev1/password", "", 200},
		{"POST", "/admin/api/clients/nm-dev1/disable", "", 204},
		{"PUT", "/admin/api/clients/nm-dev1/roles/nm-ns2", "", 204},
		{"DELETE", "/admin/api/clients/nm-dev1/roles/nm-ns2", "", 204},
		{"GET", "/admin/api/roles/nm-ns1", "", 200},
		{"POST", "/admin/api/roles/nm-ns1/acls", `{"type":"subscribePattern","topic":"nm/ns1/+/status"}`, 201},
		{"POST", "/admin/api/roles/nm-ns1/acls/remove", `{"type":"subscribePattern","topic":"nm/ns1/+/status"}`, 204},
		{"DELETE", "/admin/api/roles/nm-ns2?force=true", "", 204},
		{"DELETE", "/admin/api/clients/nm-dev2", "", 204},
	}
	for _, c := range ok {
		if rec := do(h, c.method, c.path, nmToken, c.body); rec.Code != c.code {
			t.Errorf("%s %s: %d %s, want %d", c.method, c.path, rec.Code, rec.Body, c.code)
		}
	}
	if !b.wrote() {
		t.Error("expected broker writes")
	}
}

func TestRestrictedTokenTopicsMustStayUnderTheRoot(t *testing.T) {
	h, b := restrictedServer(t)
	bad := []string{"#", "+/ns1/#", "+/#", "nm", "nmx/ns1/#", "other/nm/x", "$SYS/#", "$CONTROL/dynamic-security/v1", "/nm/x", "nm#"}
	for _, topic := range bad {
		for _, typ := range []string{"publishClientSend", "subscribePattern"} {
			body := `{"type":"` + typ + `","topic":` + jsonString(topic) + `}`
			if rec := do(h, "POST", "/admin/api/roles/nm-ns1/acls", nmToken, body); rec.Code != 403 && rec.Code != 400 {
				t.Errorf("add %s %s: %d", typ, topic, rec.Code)
			} else if rec.Code == 403 && !strings.Contains(rec.Body.String(), "forbidden_topic") {
				t.Errorf("add %s %s: %s", typ, topic, rec.Body)
			}
			if rec := do(h, "POST", "/admin/api/roles/nm-ns1/acls/remove", nmToken, body); rec.Code != 403 && rec.Code != 400 {
				t.Errorf("remove %s %s: %d", typ, topic, rec.Code)
			}
		}
		// And at role creation, where the ACLs arrive together with the role.
		create := `{"name":"nm-bad","acls":[{"type":"publishClientSend","topic":"nm/ok/#"},{"type":"subscribePattern","topic":` + jsonString(topic) + `}]}`
		if rec := do(h, "POST", "/admin/api/roles", nmToken, create); rec.Code != 403 && rec.Code != 400 {
			t.Errorf("create with %s: %d", topic, rec.Code)
		}
	}
	// Specifically, "#", "+/..." and '$' topics answer forbidden_topic.
	for _, topic := range []string{"#", "+/ns1/#", "$SYS/#"} {
		rec := do(h, "POST", "/admin/api/roles/nm-ns1/acls", nmToken, `{"type":"subscribePattern","topic":`+jsonString(topic)+`}`)
		if rec.Code != 403 || !strings.Contains(rec.Body.String(), "forbidden_topic") {
			t.Errorf("%s: %d %s", topic, rec.Code, rec.Body)
		}
	}
	if b.wrote() {
		t.Fatalf("no ACL outside the root may reach the broker: %v", b.commands)
	}
	// The unrestricted token may still grant "#" (legacy nmnw-style roles).
	if rec := do(h, "POST", "/admin/api/roles/nmnw/acls", openToken, `{"type":"subscribePattern","topic":"#"}`); rec.Code != 201 {
		t.Errorf("unrestricted token: %d %s", rec.Code, rec.Body)
	}
}

func TestRestrictedTokenDoesNotLeakTheClientCount(t *testing.T) {
	h, b := restrictedServer(t)
	b.fn = func(map[string]any) (json.RawMessage, error) { return json.RawMessage(`{"totalCount":42}`), nil }
	for token, want := range map[string]bool{nmToken: false, openToken: true} {
		rec := do(h, "GET", "/admin/api/server", token, "")
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if _, has := out["clients"]; has != want {
			t.Errorf("token %s: clients present=%v: %s", token[:8], has, rec.Body)
		}
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
