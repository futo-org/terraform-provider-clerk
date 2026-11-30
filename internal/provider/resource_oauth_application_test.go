package provider

import (
	"fmt"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

func TestAccOAuthApplicationResource(t *testing.T) {
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			// Create and verify
			{
				Config: testAccOAuthApplicationConfig("Test OAuth App", "https://example.com/oauth/callback", "profile email"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(
						"clerk_oauth_application.test",
						tfjsonpath.New("name"),
						knownvalue.StringExact("Test OAuth App"),
					),
					statecheck.ExpectKnownValue(
						"clerk_oauth_application.test",
						tfjsonpath.New("callback_url"),
						knownvalue.StringExact("https://example.com/oauth/callback"),
					),
					statecheck.ExpectKnownValue(
						"clerk_oauth_application.test",
						tfjsonpath.New("scopes"),
						knownvalue.StringExact("profile email"),
					),
					statecheck.ExpectKnownValue(
						"clerk_oauth_application.test",
						tfjsonpath.New("public"),
						knownvalue.Bool(false),
					),
				},
			},
			// Import
			{
				ResourceName:            "clerk_oauth_application.test",
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"client_secret", "scopes"},
			},
			// Update name
			{
				Config: testAccOAuthApplicationConfig("Updated OAuth App", "https://example.com/oauth/callback", "profile email"),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(
						"clerk_oauth_application.test",
						tfjsonpath.New("name"),
						knownvalue.StringExact("Updated OAuth App"),
					),
				},
			},
		},
	})
}

func testAccOAuthApplicationConfig(name, callbackURL, scopes string) string {
	return fmt.Sprintf(`
resource "clerk_oauth_application" "test" {
  name         = %[1]q
  callback_url = %[2]q
  scopes       = %[3]q
  public       = false
}
`, name, callbackURL, scopes)
}

func TestAccOAuthApplicationResource_redirectURIs(t *testing.T) {
	const addr = "clerk_oauth_application.test"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: testAccOAuthApplicationRedirectURIsConfig(`["https://a.example.com/cb", "https://b.example.com/cb"]`, "profile email", true),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("redirect_uris"), knownvalue.SetExact([]knownvalue.Check{
						knownvalue.StringExact("https://a.example.com/cb"),
						knownvalue.StringExact("https://b.example.com/cb"),
					})),
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("pkce_required"), knownvalue.Bool(true)),
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("device_authorization_grant_enabled"), knownvalue.Bool(false)),
					statecheck.ExpectSensitiveValue(addr, tfjsonpath.New("client_secret")),
				},
			},
			// Changing scopes sends offline_access, which Clerk requires on PATCH.
			{
				Config: testAccOAuthApplicationRedirectURIsConfig(`["https://b.example.com/cb"]`, "email profile public_metadata", false),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("scopes"), knownvalue.StringExact("email profile public_metadata")),
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("pkce_required"), knownvalue.Bool(false)),
				},
			},
			{
				ResourceName:            addr,
				ImportState:             true,
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"client_secret", "scopes"},
			},
		},
	})
}

func testAccOAuthApplicationRedirectURIsConfig(uris, scopes string, pkce bool) string {
	return fmt.Sprintf(`
resource "clerk_oauth_application" "test" {
  name          = "tf-acc-redirect-uris"
  redirect_uris = %[1]s
  scopes        = %[2]q
  public        = false
  pkce_required = %[3]t
}
`, uris, scopes, pkce)
}
