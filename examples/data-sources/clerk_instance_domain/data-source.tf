# The instance's primary domain.
data "clerk_instance_domain" "primary" {}

# Use the issuer to configure an OIDC relying party.
output "oidc_issuer" {
  value = data.clerk_instance_domain.primary.issuer
}

# Create the DNS records Clerk needs, here with the Cloudflare provider.
resource "cloudflare_dns_record" "clerk" {
  for_each = { for t in data.clerk_instance_domain.primary.dns_targets : t.host => t }

  zone_id = var.zone_id
  name    = each.value.host
  type    = each.value.record_type
  content = each.value.value
  ttl     = 1
  proxied = false
}

variable "zone_id" {
  type = string
}
