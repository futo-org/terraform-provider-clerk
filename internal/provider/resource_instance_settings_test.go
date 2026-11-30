package provider

import (
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
)

// Changes the support email and allowed origins of the test instance. Run it
// only against a disposable instance.
func TestAccInstanceSettingsResource(t *testing.T) {
	const addr = "clerk_instance_settings.test"
	resource.Test(t, resource.TestCase{
		PreCheck:                 func() { testAccPreCheck(t) },
		ProtoV6ProviderFactories: testAccProtoV6ProviderFactories,
		Steps: []resource.TestStep{
			{
				Config: `
resource "clerk_instance_settings" "test" {
  support_email   = "support@example.com"
  allowed_origins = ["chrome-extension://tfacc"]
}
`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("environment_type"), knownvalue.StringExact("development")),
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("allowed_origins"), knownvalue.SetExact([]knownvalue.Check{
						knownvalue.StringExact("chrome-extension://tfacc"),
					})),
				},
			},
			{
				Config: `
resource "clerk_instance_settings" "test" {
  support_email   = ""
  allowed_origins = []
}
`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue(addr, tfjsonpath.New("allowed_origins"), knownvalue.SetSizeExact(0)),
				},
			},
		},
	})
}
