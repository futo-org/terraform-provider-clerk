package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

// TestOAuthApplicationMockLifecycle runs real plans and applies against a
// mock Clerk API to check that Clerk's scope and redirect URI normalization
// causes no diff after apply, and that updates keep offline_access.
func TestOAuthApplicationMockLifecycle(t *testing.T) {
	requireTerraformBinary(t)
	useMockClerk(t, newMockOAuthApps())

	const addr = "clerk_oauth_application.test"
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
resource "clerk_oauth_application" "test" {
  name                               = "CLI"
  redirect_uris                      = ["https://a.example/cb", "https://b.example/cb"]
  scopes                             = "profile email"
  public                             = true
  pkce_required                      = true
  device_authorization_grant_enabled = true
}`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("scopes"), knownvalue.StringExact("profile email")),
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("device_authorization_grant_enabled"), knownvalue.Bool(true)),
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("pkce_required"), knownvalue.Bool(true)),
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("client_secret"), knownvalue.StringExact("secret_oa_mock1")),
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("redirect_uris"), knownvalue.SetExact([]knownvalue.Check{
						knownvalue.StringExact("https://a.example/cb"),
						knownvalue.StringExact("https://b.example/cb"),
					})),
				},
			},
			{
				// Changing scopes must PATCH with offline_access (the mock
				// rejects it otherwise) and leave no diff.
				Config: `
resource "clerk_oauth_application" "test" {
  name                               = "CLI"
  redirect_uris                      = ["https://b.example/cb"]
  scopes                             = "email profile public_metadata"
  public                             = true
  pkce_required                      = true
  device_authorization_grant_enabled = false
}`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("scopes"), knownvalue.StringExact("email profile public_metadata")),
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("device_authorization_grant_enabled"), knownvalue.Bool(false)),
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("callback_url"), knownvalue.StringExact("https://b.example/cb")),
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("client_secret"), knownvalue.StringExact("secret_oa_mock1")),
				},
			},
			{
				ResourceName:            addr,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"client_secret", "scopes"},
			},
			{
				// Legacy single callback_url still works.
				Config: `
resource "clerk_oauth_application" "test" {
  name         = "CLI"
  callback_url = "https://c.example/cb"
  scopes       = "profile email public_metadata"
  public       = true
}`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("redirect_uris"), knownvalue.SetExact([]knownvalue.Check{
						knownvalue.StringExact("https://c.example/cb"),
					})),
				},
			},
		},
	})
}
