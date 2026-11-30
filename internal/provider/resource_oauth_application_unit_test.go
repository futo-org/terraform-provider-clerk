package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/clerk/clerk-sdk-go/v2"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
)

const oauthAppResponse = `{
	"object": "oauth_application",
	"id": "oa_123",
	"instance_id": "ins_1",
	"name": "App",
	"client_id": "cid",
	"client_secret": "shh",
	"public": false,
	"scopes": "email offline_access profile",
	"redirect_uris": ["https://b.example/cb", "https://a.example/cb"],
	"callback_url": "https://b.example/cb",
	"consent_screen_enabled": true,
	"pkce_required": true,
	"device_authorization_grant_enabled": true,
	"authorize_url": "https://x/oauth/authorize",
	"token_fetch_url": "https://x/oauth/token",
	"user_info_url": "https://x/oauth/userinfo",
	"discovery_url": "https://x/.well-known/openid-configuration",
	"token_introspection_url": "https://x/oauth/token_info",
	"created_at": 1700000000000,
	"updated_at": 1700000000000
}`

func newOAuthAppTestServer(t *testing.T, status int, response string) (*httptest.Server, *[]recordedRequest) {
	t.Helper()
	var requests []recordedRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := recordedRequest{method: r.Method, path: r.URL.Path}
		raw, _ := io.ReadAll(r.Body)
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &rec.body); err != nil {
				t.Errorf("request body is not JSON: %s", raw)
			}
		}
		requests = append(requests, rec)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(response))
	}))
	t.Cleanup(server.Close)
	return server, &requests
}

func newOAuthAppTestResource(serverURL string) (*OAuthApplicationResource, resource.SchemaResponse) {
	r := &OAuthApplicationResource{backend: clerk.NewBackend(&clerk.BackendConfig{
		Key: clerk.String("sk_test_x"),
		URL: clerk.String(serverURL),
	})}
	s := resource.SchemaResponse{}
	r.Schema(context.Background(), resource.SchemaRequest{}, &s)
	return r, s
}

// unknownOAuthAppPlan is a plan for a new application where every computed
// attribute is still unknown.
func unknownOAuthAppPlan() OAuthApplicationResourceModel {
	return OAuthApplicationResourceModel{
		ID:                              types.StringUnknown(),
		Name:                            types.StringValue("App"),
		RedirectURIs:                    types.SetUnknown(types.StringType),
		CallbackURL:                     types.StringUnknown(),
		Scopes:                          OAuthScopesValue{StringValue: basetypes.NewStringUnknown()},
		Public:                          types.BoolValue(false),
		ConsentScreenEnabled:            types.BoolUnknown(),
		PKCERequired:                    types.BoolUnknown(),
		DeviceAuthorizationGrantEnabled: types.BoolUnknown(),
		ClientID:                        types.StringUnknown(),
		ClientSecret:                    types.StringUnknown(),
		DiscoveryURL:                    types.StringUnknown(),
		AuthorizeURL:                    types.StringUnknown(),
		TokenFetchURL:                   types.StringUnknown(),
		UserInfoURL:                     types.StringUnknown(),
		TokenIntrospectionURL:           types.StringUnknown(),
		CreatedAt:                       types.StringUnknown(),
		UpdatedAt:                       types.StringUnknown(),
	}
}

func oauthAppPlan(t *testing.T, s resource.SchemaResponse, m OAuthApplicationResourceModel) tfsdk.Plan {
	t.Helper()
	p := tfsdk.Plan{Schema: s.Schema}
	if diags := p.Set(context.Background(), &m); diags.HasError() {
		t.Fatalf("building plan: %v", diags)
	}
	return p
}

func TestOAuthApplicationCreateSendsNewFieldsAndCapturesSecret(t *testing.T) {
	server, requests := newOAuthAppTestServer(t, http.StatusOK, oauthAppResponse)
	r, s := newOAuthAppTestResource(server.URL)
	ctx := context.Background()

	plan := unknownOAuthAppPlan()
	plan.RedirectURIs = stringSet(t, "https://a.example/cb", "https://b.example/cb")
	plan.Scopes = NewOAuthScopesValue("profile email")
	plan.PKCERequired = types.BoolValue(true)
	plan.DeviceAuthorizationGrantEnabled = types.BoolValue(true)

	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s.Schema}}
	r.Create(ctx, resource.CreateRequest{Plan: oauthAppPlan(t, s, plan)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create failed: %v", resp.Diagnostics)
	}

	if len(*requests) != 1 || (*requests)[0].method != http.MethodPost || (*requests)[0].path != "/oauth_applications" {
		t.Fatalf("expected one POST /oauth_applications, got %v", *requests)
	}
	body := (*requests)[0].body
	uris, _ := body["redirect_uris"].([]any)
	if len(uris) != 2 {
		t.Errorf("redirect_uris = %v", body["redirect_uris"])
	}
	for k, want := range map[string]any{
		"name": "App", "scopes": "profile email", "public": false,
		"pkce_required": true, "device_authorization_grant_enabled": true,
	} {
		if !reflect.DeepEqual(body[k], want) {
			t.Errorf("%s = %v, want %v", k, body[k], want)
		}
	}
	if _, ok := body["callback_url"]; ok {
		t.Errorf("callback_url must not be sent with redirect_uris: %v", body)
	}
	if _, ok := body["consent_screen_enabled"]; ok {
		t.Errorf("unknown consent_screen_enabled must not be sent: %v", body)
	}

	var state OAuthApplicationResourceModel
	if diags := resp.State.Get(ctx, &state); diags.HasError() {
		t.Fatalf("reading state: %v", diags)
	}
	if state.ClientSecret.ValueString() != "shh" {
		t.Errorf("client_secret not captured: %q", state.ClientSecret.ValueString())
	}
	if !state.RedirectURIs.Equal(stringSet(t, "https://a.example/cb", "https://b.example/cb")) {
		t.Errorf("redirect_uris = %v", state.RedirectURIs)
	}
	if !state.DeviceAuthorizationGrantEnabled.ValueBool() || !state.PKCERequired.ValueBool() {
		t.Errorf("flags not read back: %+v", state)
	}
	if state.TokenIntrospectionURL.ValueString() != "https://x/oauth/token_info" {
		t.Errorf("token_introspection_url = %q", state.TokenIntrospectionURL.ValueString())
	}
}

func TestOAuthApplicationCreateWithLegacyCallbackURL(t *testing.T) {
	server, requests := newOAuthAppTestServer(t, http.StatusOK, oauthAppResponse)
	r, s := newOAuthAppTestResource(server.URL)

	plan := unknownOAuthAppPlan()
	plan.CallbackURL = types.StringValue("https://b.example/cb")

	resp := &resource.CreateResponse{State: tfsdk.State{Schema: s.Schema}}
	r.Create(context.Background(), resource.CreateRequest{Plan: oauthAppPlan(t, s, plan)}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Create failed: %v", resp.Diagnostics)
	}
	body := (*requests)[0].body
	if body["callback_url"] != "https://b.example/cb" {
		t.Errorf("callback_url = %v", body["callback_url"])
	}
	if _, ok := body["redirect_uris"]; ok {
		t.Errorf("redirect_uris must not be sent when unknown: %v", body)
	}
	if _, ok := body["scopes"]; ok {
		t.Errorf("unknown scopes must not be sent: %v", body)
	}
}

// Clerk rejects a PATCH whose scopes omit offline_access.
func TestOAuthApplicationUpdateAddsOfflineAccess(t *testing.T) {
	server, requests := newOAuthAppTestServer(t, http.StatusOK, oauthAppResponse)
	r, s := newOAuthAppTestResource(server.URL)
	ctx := context.Background()

	prior := unknownOAuthAppPlan()
	mapOAuthApplicationToModel(ctx, &oauthApplication{ID: "oa_123", Name: "App", Scopes: "profile"}, &prior)
	prior.ClientSecret = types.StringValue("shh")
	state := tfsdk.State{Schema: s.Schema}
	if diags := state.Set(ctx, &prior); diags.HasError() {
		t.Fatalf("setting state: %v", diags)
	}

	plan := prior
	plan.Scopes = NewOAuthScopesValue("profile email")
	plan.RedirectURIs = stringSet(t, "https://a.example/cb", "https://b.example/cb")
	plan.CallbackURL = types.StringUnknown()
	plan.UpdatedAt = types.StringUnknown()

	resp := &resource.UpdateResponse{State: tfsdk.State{Schema: s.Schema}}
	r.Update(ctx, resource.UpdateRequest{Plan: oauthAppPlan(t, s, plan), State: state}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Update failed: %v", resp.Diagnostics)
	}
	got := (*requests)[0]
	if got.method != http.MethodPatch || got.path != "/oauth_applications/oa_123" {
		t.Fatalf("expected PATCH /oauth_applications/oa_123, got %s %s", got.method, got.path)
	}
	if got.body["scopes"] != "profile email offline_access" {
		t.Errorf("scopes = %v", got.body["scopes"])
	}
	var after OAuthApplicationResourceModel
	resp.State.Get(ctx, &after)
	if after.ClientSecret.ValueString() != "shh" {
		t.Errorf("client_secret not preserved: %q", after.ClientSecret.ValueString())
	}
}

func TestOAuthApplicationReadNotFoundRemovesResource(t *testing.T) {
	server, _ := newOAuthAppTestServer(t, http.StatusNotFound, `{"errors":[{"code":"resource_not_found","message":"not found"}]}`)
	r, s := newOAuthAppTestResource(server.URL)
	ctx := context.Background()

	prior := unknownOAuthAppPlan()
	mapOAuthApplicationToModel(ctx, &oauthApplication{ID: "oa_123", Name: "App", Scopes: "profile"}, &prior)
	prior.ClientSecret = types.StringValue("")
	state := tfsdk.State{Schema: s.Schema}
	if diags := state.Set(ctx, &prior); diags.HasError() {
		t.Fatalf("setting state: %v", diags)
	}
	resp := &resource.ReadResponse{State: state}
	r.Read(ctx, resource.ReadRequest{State: state}, resp)
	if resp.Diagnostics.HasError() {
		t.Fatalf("Read failed: %v", resp.Diagnostics)
	}
	if !resp.State.Raw.IsNull() {
		t.Errorf("expected resource to be removed from state")
	}
}

func TestOAuthApplicationValidateConfigConflict(t *testing.T) {
	r, s := newOAuthAppTestResource("http://unused")
	m := unknownOAuthAppPlan()
	m.RedirectURIs = stringSet(t, "https://a.example/cb")
	m.CallbackURL = types.StringValue("https://a.example/cb")
	p := oauthAppPlan(t, s, m)
	resp := &resource.ValidateConfigResponse{}
	r.ValidateConfig(context.Background(), resource.ValidateConfigRequest{Config: tfsdk.Config{Schema: s.Schema, Raw: p.Raw}}, resp)
	if !resp.Diagnostics.HasError() {
		t.Fatalf("expected a conflict error")
	}
}

func TestOAuthScopesSemanticEquality(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		a, b string
		want bool
	}{
		{"profile email", "email offline_access profile", true},
		{"profile  email profile", "email profile", true},
		{"profile", "profile email", false},
		{"", "offline_access", true},
	}
	for _, c := range cases {
		got, diags := NewOAuthScopesValue(c.a).StringSemanticEquals(ctx, NewOAuthScopesValue(c.b))
		if diags.HasError() || got != c.want {
			t.Errorf("%q ~ %q = %v, want %v", c.a, c.b, got, c.want)
		}
	}
	if got := withImplicitOAuthScopes("profile email"); got != "profile email offline_access" {
		t.Errorf("withImplicitOAuthScopes = %q", got)
	}
	if got := withImplicitOAuthScopes("offline_access profile"); got != "offline_access profile" {
		t.Errorf("withImplicitOAuthScopes = %q", got)
	}
}
