package provider

import (
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

const mockDomainsResponse = `{"data":[
 {"object":"domain","id":"dmn_sat","name":"sat.example.org","is_satellite":true,"frontend_api_url":"https://clerk.sat.example.org","accounts_portal_url":null,"proxy_url":null,"development_origin":"","cname_targets":[]},
 {"object":"domain","id":"dmn_1","name":"example.org","is_satellite":false,"frontend_api_url":"https://clerk.example.org","accounts_portal_url":"https://accounts.example.org","proxy_url":null,"development_origin":"",
  "cname_targets":[{"host":"clerk.example.org","value":"frontend-api.clerk.services","required":true}],
  "dns_targets":[{"host":"clerk.example.org","value":"frontend-api.clerk.services","record_type":"CNAME","required":true,"automation_disposition":"safe_to_create"},
                 {"host":"clk._domainkey.example.org","value":"dkim1.x.clerk.services","record_type":"CNAME","required":true}]}
],"total_count":2}`

// mockInstance serves GET/PATCH /instance and GET /domains, recording PATCH
// bodies. Like Clerk, GET keeps returning the previous allowed_origins for a
// few reads after a PATCH (staleReads).
type mockInstance struct {
	mu         sync.Mutex
	origins    []string
	prev       []string
	stale      int
	staleReads int
	patches    []map[string]any
}

func (m *mockInstance) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/domains" && r.Method == http.MethodGet:
		_, _ = w.Write([]byte(mockDomainsResponse))
	case r.URL.Path == "/instance" && r.Method == http.MethodGet:
		origins := m.origins
		if m.stale > 0 {
			m.stale--
			origins = m.prev
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"object": "instance", "id": "ins_mock", "environment_type": "development",
			"allowed_origins": origins, "allowed_subdomains": []string{}, "subdomain_allowlist_enabled": false,
		})
	case r.URL.Path == "/instance" && r.Method == http.MethodPatch:
		raw, _ := io.ReadAll(r.Body)
		body := map[string]any{}
		_ = json.Unmarshal(raw, &body)
		m.patches = append(m.patches, body)
		if v, ok := body["allowed_origins"].([]any); ok {
			m.prev, m.stale = m.origins, m.staleReads
			m.origins = []string{}
			for _, o := range v {
				m.origins = append(m.origins, o.(string))
			}
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":[{"code":"resource_not_found","message":"not found"}]}`))
	}
}

func TestInstanceSettingsAndDomainMock(t *testing.T) {
	requireTerraformBinary(t)
	mock := &mockInstance{staleReads: 2}
	useMockClerk(t, mock)
	prevPoll := instanceReadAfterWritePoll
	instanceReadAfterWritePoll = 10 * time.Millisecond
	t.Cleanup(func() { instanceReadAfterWritePoll = prevPoll })

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
resource "clerk_instance_settings" "this" {
  support_email   = "support@example.org"
  allowed_origins = ["chrome-extension://abc"]
}

data "clerk_instance_domain" "primary" {}
`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("clerk_instance_settings.this", tfjsonpath.New("id"), knownvalue.StringExact("ins_mock")),
					statecheck.ExpectKnownValue("clerk_instance_settings.this", tfjsonpath.New("support_email"), knownvalue.StringExact("support@example.org")),
					statecheck.ExpectKnownValue("data.clerk_instance_domain.primary", tfjsonpath.New("name"), knownvalue.StringExact("example.org")),
					statecheck.ExpectKnownValue("data.clerk_instance_domain.primary", tfjsonpath.New("issuer"), knownvalue.StringExact("https://clerk.example.org")),
					statecheck.ExpectKnownValue("data.clerk_instance_domain.primary", tfjsonpath.New("dns_targets").AtSliceIndex(1).AtMapKey("automation_disposition"), knownvalue.StringExact("")),
					statecheck.ExpectKnownValue("data.clerk_instance_domain.primary", tfjsonpath.New("cname_targets").AtSliceIndex(0).AtMapKey("value"), knownvalue.StringExact("frontend-api.clerk.services")),
				},
			},
			{
				// Removing support_email must not send it again.
				Config: `
resource "clerk_instance_settings" "this" {
  hibp = true
}

data "clerk_instance_domain" "sat" {
  name = "sat.example.org"
}
`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("data.clerk_instance_domain.sat", tfjsonpath.New("is_satellite"), knownvalue.Bool(true)),
					statecheck.ExpectKnownValue("clerk_instance_settings.this", tfjsonpath.New("allowed_origins"), knownvalue.SetExact([]knownvalue.Check{knownvalue.StringExact("chrome-extension://abc")})),
				},
			},
		},
	})

	if len(mock.patches) != 2 {
		t.Fatalf("expected 2 PATCH requests, got %v", mock.patches)
	}
	if _, ok := mock.patches[1]["support_email"]; ok || mock.patches[1]["hibp"] != true || len(mock.patches[1]) != 1 {
		t.Errorf("second PATCH should only send hibp, got %v", mock.patches[1])
	}
}

func TestSelectInstanceDomainNeedsNameWhenAmbiguous(t *testing.T) {
	domains := []instanceDomain{{Name: "a.accounts.dev"}, {Name: "example.org"}}
	if _, err := selectInstanceDomain(domains, ""); err == nil {
		t.Fatal("expected an error for two non-satellite domains")
	}
	d, err := selectInstanceDomain(domains, "EXAMPLE.org")
	if err != nil || d.Name != "example.org" {
		t.Fatalf("got %v, %v", d, err)
	}
}

// If GET never catches up, the value Clerk accepted is stored instead of
// failing the apply with an inconsistent result.
func TestInstanceSettingsStaleReadFallsBackToSentOrigins(t *testing.T) {
	requireTerraformBinary(t)
	mock := &mockInstance{staleReads: 1000}
	useMockClerk(t, mock)
	prevPoll, prevTimeout := instanceReadAfterWritePoll, instanceReadAfterWriteTimeout
	instanceReadAfterWritePoll, instanceReadAfterWriteTimeout = 10*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { instanceReadAfterWritePoll, instanceReadAfterWriteTimeout = prevPoll, prevTimeout })

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{{
			Config: `
resource "clerk_instance_settings" "this" {
  allowed_origins = ["https://app.example.org"]
}`,
			// The refresh after apply still sees the stale list, so a
			// non-empty plan is expected here.
			ExpectNonEmptyPlan: true,
			ConfigStateChecks: []statecheck.StateCheck{
				statecheck.ExpectKnownValue("clerk_instance_settings.this", tfjsonpath.New("allowed_origins"),
					knownvalue.SetExact([]knownvalue.Check{knownvalue.StringExact("https://app.example.org")})),
			},
		}},
	})
}
