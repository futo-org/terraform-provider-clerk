package provider

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
)

// requireTerraformBinary skips a mock end-to-end test unless a Terraform or
// OpenTofu binary is available locally, so `make test` never downloads one.
func requireTerraformBinary(t *testing.T) {
	t.Helper()
	if p := os.Getenv("TF_ACC_TERRAFORM_PATH"); p != "" {
		return
	}
	for _, name := range []string{"terraform", "tofu"} {
		if p, err := exec.LookPath(name); err == nil {
			t.Setenv("TF_ACC_TERRAFORM_PATH", p)
			if name == "tofu" {
				t.Setenv("TF_ACC_PROVIDER_NAMESPACE", "hashicorp")
			}
			return
		}
	}
	t.Skip("no terraform or tofu binary on PATH; set TF_ACC_TERRAFORM_PATH to run")
}

// useMockClerk points the Clerk SDK at handler for the rest of the test and
// sets a dummy instance key.
func useMockClerk(t *testing.T, handler http.Handler) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	prev := clerkAPIURLOverride
	clerkAPIURLOverride = server.URL
	t.Cleanup(func() { clerkAPIURLOverride = prev })
	t.Setenv("CLERK_API_KEY", "sk_test_mock")
}

// mockOAuthApps is an in-memory /oauth_applications that behaves like Clerk
// where it matters for plans: it adds offline_access and sorts scopes, returns
// redirect URIs in its own order, rejects a PATCH whose scopes omit
// offline_access, and only returns the client secret on creation.
type mockOAuthApps struct {
	mu   sync.Mutex
	apps map[string]map[string]any
	seq  int
}

func newMockOAuthApps() *mockOAuthApps {
	return &mockOAuthApps{apps: map[string]map[string]any{}}
}

func (m *mockOAuthApps) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")

	var body map[string]any
	raw, _ := io.ReadAll(r.Body)
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &body)
	}

	id := strings.TrimPrefix(r.URL.Path, "/oauth_applications")
	id = strings.TrimPrefix(id, "/")
	switch {
	case r.Method == http.MethodPost && id == "":
		m.seq++
		id = "oa_mock" + string(rune('0'+m.seq))
		app := map[string]any{
			"object": "oauth_application", "id": id, "name": body["name"],
			"client_id": "cid_" + id, "public": body["public"],
			"scopes": "profile email", "redirect_uris": []any{}, "callback_url": "",
			"consent_screen_enabled": true, "pkce_required": false, "device_authorization_grant_enabled": false,
			"authorize_url": "https://mock/oauth/authorize", "token_fetch_url": "https://mock/oauth/token",
			"user_info_url": "https://mock/oauth/userinfo", "discovery_url": "https://mock/.well-known/openid-configuration",
			"token_introspection_url": "https://mock/oauth/token_info", "created_at": 1700000000000, "updated_at": 1700000000000,
		}
		m.apply(app, body)
		m.apps[id] = app
		out := copyMap(app)
		out["client_secret"] = "secret_" + id
		_ = json.NewEncoder(w).Encode(out)
	case id != "" && m.apps[id] == nil:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[{"code":"resource_not_found","message":"not found"}]}`))
	case r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(m.apps[id])
	case r.Method == http.MethodPatch:
		if s, ok := body["scopes"].(string); ok && !strings.Contains(" "+s+" ", " offline_access ") {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"errors":[{"code":"form_param_value_invalid","message":"offline_access is required"}]}`))
			return
		}
		m.apply(m.apps[id], body)
		_ = json.NewEncoder(w).Encode(m.apps[id])
	case r.Method == http.MethodDelete:
		delete(m.apps, id)
		_, _ = w.Write([]byte(`{"object":"oauth_application","id":"` + id + `","deleted":true}`))
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (m *mockOAuthApps) apply(app, body map[string]any) {
	for _, k := range []string{"name", "consent_screen_enabled", "pkce_required", "device_authorization_grant_enabled"} {
		if v, ok := body[k]; ok {
			app[k] = v
		}
	}
	if v, ok := body["scopes"].(string); ok {
		app["scopes"] = v
	}
	// Clerk adds offline_access and returns the scopes in its own order.
	scopes := strings.Fields(app["scopes"].(string) + " offline_access")
	sort.Strings(scopes)
	app["scopes"] = strings.Join(slices.Compact(scopes), " ")
	if v, ok := body["redirect_uris"].([]any); ok {
		// Clerk's order is its own: return them reversed.
		rev := make([]any, len(v))
		for i := range v {
			rev[len(v)-1-i] = v[i]
		}
		app["redirect_uris"] = rev
	} else if v, ok := body["callback_url"].(string); ok {
		app["redirect_uris"] = []any{v}
	}
	if uris := app["redirect_uris"].([]any); len(uris) > 0 {
		app["callback_url"] = uris[0]
	} else {
		app["callback_url"] = ""
	}
}

func copyMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out[k] = in[k]
	}
	return out
}
