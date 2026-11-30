# A confidential client for a web app.
resource "clerk_oauth_application" "web" {
  name          = "My Web App"
  redirect_uris = ["https://app.example.com/oauth/callback", "http://localhost:3000/oauth/callback"]
  scopes        = "openid profile email"
  public        = false
  pkce_required = true
}

# A public client for a CLI that signs in with the device authorization grant.
resource "clerk_oauth_application" "cli" {
  name                               = "My CLI"
  scopes                             = "openid profile email"
  public                             = true
  device_authorization_grant_enabled = true
}

# client_secret is only returned when the application is created. Copy it to
# a secret store from state, for example:
output "web_client_secret" {
  value     = clerk_oauth_application.web.client_secret
  sensitive = true
}
