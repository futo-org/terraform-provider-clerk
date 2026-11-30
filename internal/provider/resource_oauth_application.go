package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/clerk/clerk-sdk-go/v2"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/boolplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
)

const oauthApplicationsPath = "/oauth_applications"

var (
	_ resource.Resource                   = &OAuthApplicationResource{}
	_ resource.ResourceWithConfigure      = &OAuthApplicationResource{}
	_ resource.ResourceWithImportState    = &OAuthApplicationResource{}
	_ resource.ResourceWithValidateConfig = &OAuthApplicationResource{}
)

func NewOAuthApplicationResource() resource.Resource {
	return &OAuthApplicationResource{}
}

// OAuthApplicationResource manages a Clerk OAuth application. clerk-sdk-go's
// oauthapplication params lack redirect_uris, pkce_required and
// device_authorization_grant_enabled, so the resource sends its own params
// through the SDK backend.
type OAuthApplicationResource struct {
	backend clerk.Backend
}

type OAuthApplicationResourceModel struct {
	ID                              types.String     `tfsdk:"id"`
	Name                            types.String     `tfsdk:"name"`
	RedirectURIs                    types.Set        `tfsdk:"redirect_uris"`
	CallbackURL                     types.String     `tfsdk:"callback_url"`
	Scopes                          OAuthScopesValue `tfsdk:"scopes"`
	Public                          types.Bool       `tfsdk:"public"`
	ConsentScreenEnabled            types.Bool       `tfsdk:"consent_screen_enabled"`
	PKCERequired                    types.Bool       `tfsdk:"pkce_required"`
	DeviceAuthorizationGrantEnabled types.Bool       `tfsdk:"device_authorization_grant_enabled"`
	ClientID                        types.String     `tfsdk:"client_id"`
	ClientSecret                    types.String     `tfsdk:"client_secret"`
	DiscoveryURL                    types.String     `tfsdk:"discovery_url"`
	AuthorizeURL                    types.String     `tfsdk:"authorize_url"`
	TokenFetchURL                   types.String     `tfsdk:"token_fetch_url"`
	UserInfoURL                     types.String     `tfsdk:"user_info_url"`
	TokenIntrospectionURL           types.String     `tfsdk:"token_introspection_url"`
	CreatedAt                       types.String     `tfsdk:"created_at"`
	UpdatedAt                       types.String     `tfsdk:"updated_at"`
}

// oauthApplication is the API object returned by the /oauth_applications
// endpoints. ClientSecret is only present in the create response.
type oauthApplication struct {
	clerk.APIResource
	ID                              string   `json:"id"`
	Name                            string   `json:"name"`
	ClientID                        string   `json:"client_id"`
	ClientSecret                    *string  `json:"client_secret,omitempty"`
	Public                          bool     `json:"public"`
	Scopes                          string   `json:"scopes"`
	RedirectURIs                    []string `json:"redirect_uris"`
	CallbackURL                     string   `json:"callback_url"`
	ConsentScreenEnabled            bool     `json:"consent_screen_enabled"`
	PKCERequired                    bool     `json:"pkce_required"`
	DeviceAuthorizationGrantEnabled bool     `json:"device_authorization_grant_enabled"`
	AuthorizeURL                    string   `json:"authorize_url"`
	TokenFetchURL                   string   `json:"token_fetch_url"`
	UserInfoURL                     string   `json:"user_info_url"`
	DiscoveryURL                    string   `json:"discovery_url"`
	TokenIntrospectionURL           string   `json:"token_introspection_url"`
	CreatedAt                       int64    `json:"created_at"`
	UpdatedAt                       int64    `json:"updated_at"`
}

// oauthApplicationParams is the POST and PATCH body. Unset fields are
// omitted so the API keeps (or defaults) them.
type oauthApplicationParams struct {
	clerk.APIParams
	Name                            *string   `json:"name,omitempty"`
	RedirectURIs                    *[]string `json:"redirect_uris,omitempty"`
	CallbackURL                     *string   `json:"callback_url,omitempty"`
	Scopes                          *string   `json:"scopes,omitempty"`
	Public                          *bool     `json:"public,omitempty"`
	ConsentScreenEnabled            *bool     `json:"consent_screen_enabled,omitempty"`
	PKCERequired                    *bool     `json:"pkce_required,omitempty"`
	DeviceAuthorizationGrantEnabled *bool     `json:"device_authorization_grant_enabled,omitempty"`
}

func (r *OAuthApplicationResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	data, ok := req.ProviderData.(ProviderData)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Resource Configure Type",
			"Expected ProviderData, got something else. Please report this issue.",
		)
		return
	}
	if data.APIKey == "" {
		resp.Diagnostics.AddError(
			"Missing Clerk API Key",
			"The clerk_oauth_application resource requires an api_key. Set it in the provider configuration or via the CLERK_API_KEY environment variable.",
		)
		return
	}
	r.backend = newClerkBackend(data.APIKey)
}

func (r *OAuthApplicationResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_oauth_application"
}

func (r *OAuthApplicationResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	optionalComputedBool := func(description string) schema.BoolAttribute {
		return schema.BoolAttribute{
			Optional:      true,
			Computed:      true,
			Description:   description,
			PlanModifiers: []planmodifier.Bool{boolplanmodifier.UseStateForUnknown()},
		}
	}
	computedString := func(description string) schema.StringAttribute {
		return schema.StringAttribute{
			Computed:      true,
			Description:   description,
			PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
		}
	}

	resp.Schema = schema.Schema{
		Description: "Manages a Clerk OAuth application.",
		Attributes: map[string]schema.Attribute{
			"id": computedString("Unique identifier of the OAuth application."),
			"name": schema.StringAttribute{
				Required:    true,
				Description: "Name of the OAuth application.",
			},
			"redirect_uris": schema.SetAttribute{
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				Description: "Redirect URIs of the OAuth application. Conflicts with `callback_url`. Set to `[]` to remove all redirect URIs; removing the attribute keeps the current ones.",
			},
			"callback_url": schema.StringAttribute{
				Optional:           true,
				Computed:           true,
				Description:        "Deprecated by Clerk: use `redirect_uris`. Single callback URL of the OAuth application. Conflicts with `redirect_uris`.",
				DeprecationMessage: "Clerk deprecates callback_url. Use redirect_uris instead.",
			},
			"scopes": schema.StringAttribute{
				CustomType:  OAuthScopesType{},
				Optional:    true,
				Computed:    true,
				Description: "Space-separated OAuth scopes (the application's scope ceiling). Defaults to Clerk's `profile email`. Order and duplicates are ignored, and so is `offline_access`, which Clerk always adds; it is added to updates automatically.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"public": schema.BoolAttribute{
				Required:    true,
				Description: "Whether this is a public OAuth application (no client secret; PKCE). Changing forces replacement.",
				PlanModifiers: []planmodifier.Bool{
					boolplanmodifier.RequiresReplace(),
				},
			},
			"consent_screen_enabled": optionalComputedBool("Whether the consent screen is shown in the authorization flow. Clerk defaults to `true`."),
			"pkce_required":          optionalComputedBool("Whether the application must use PKCE. Clerk defaults to `false`."),
			"device_authorization_grant_enabled": optionalComputedBool(
				"Whether the OAuth 2.0 Device Authorization Grant (RFC 8628) is enabled for this application. Clerk defaults to `false`. " +
					"Clerk only accepts `true` when the instance uses the new OAuth IdP and has a reachable device verification page.",
			),
			"client_id": computedString("OAuth client ID."),
			"client_secret": schema.StringAttribute{
				Computed:    true,
				Sensitive:   true,
				Description: "OAuth client secret. Clerk returns it only when the application is created, so it is captured then and kept in state; it is empty for public applications and after an import.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"discovery_url":           computedString("OpenID Connect discovery URL."),
			"authorize_url":           computedString("OAuth authorize URL."),
			"token_fetch_url":         computedString("OAuth token URL."),
			"user_info_url":           computedString("OAuth user info URL."),
			"token_introspection_url": computedString("OAuth token introspection URL."),
			"created_at":              computedString("Timestamp when the OAuth application was created."),
			"updated_at": schema.StringAttribute{
				Computed:    true,
				Description: "Timestamp when the OAuth application was last updated.",
			},
		},
	}
}

func (r *OAuthApplicationResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var config OAuthApplicationResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if !config.CallbackURL.IsNull() && !config.RedirectURIs.IsNull() {
		resp.Diagnostics.AddAttributeError(
			path.Root("redirect_uris"),
			"Conflicting attributes",
			"redirect_uris and callback_url cannot both be set. callback_url is deprecated; use redirect_uris.",
		)
	}
}

func (r *OAuthApplicationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan OAuthApplicationResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}

	params, diags := buildOAuthApplicationParams(ctx, &plan, false)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	params.Public = clerk.Bool(plan.Public.ValueBool())

	req2 := clerk.NewAPIRequest(http.MethodPost, oauthApplicationsPath)
	req2.SetParams(params)
	app := &oauthApplication{}
	if err := r.backend.Call(ctx, req2, app); err != nil {
		resp.Diagnostics.AddError("Unable to create OAuth application", err.Error())
		return
	}

	resp.Diagnostics.Append(mapOAuthApplicationToModel(ctx, app, &plan)...)
	plan.ClientSecret = types.StringValue("")
	if app.ClientSecret != nil {
		plan.ClientSecret = types.StringValue(*app.ClientSecret)
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	tflog.Debug(ctx, "Created OAuth application", map[string]any{"id": app.ID})
}

func (r *OAuthApplicationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state OAuthApplicationResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	app, err := r.get(ctx, state.ID.ValueString())
	if err != nil {
		if isClerkNotFound(err) {
			tflog.Warn(ctx, "OAuth application not found, removing from state", map[string]any{"id": state.ID.ValueString()})
			resp.State.RemoveResource(ctx)
			return
		}
		resp.Diagnostics.AddError(
			"Unable to read OAuth application",
			fmt.Sprintf("Could not read OAuth application ID %s: %s", state.ID.ValueString(), err.Error()),
		)
		return
	}

	resp.Diagnostics.Append(mapOAuthApplicationToModel(ctx, app, &state)...)
	if state.ClientSecret.IsNull() {
		state.ClientSecret = types.StringValue("")
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *OAuthApplicationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state OAuthApplicationResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	params, diags := buildOAuthApplicationParams(ctx, &plan, true)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}

	apiPath, err := clerk.JoinPath(oauthApplicationsPath, state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Unable to update OAuth application", err.Error())
		return
	}
	apiReq := clerk.NewAPIRequest(http.MethodPatch, apiPath)
	apiReq.SetParams(params)
	app := &oauthApplication{}
	if err := r.backend.Call(ctx, apiReq, app); err != nil {
		resp.Diagnostics.AddError("Unable to update OAuth application", err.Error())
		return
	}

	resp.Diagnostics.Append(mapOAuthApplicationToModel(ctx, app, &plan)...)
	// The API returns the secret only on creation.
	plan.ClientSecret = state.ClientSecret

	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
	tflog.Debug(ctx, "Updated OAuth application", map[string]any{"id": app.ID})
}

func (r *OAuthApplicationResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state OAuthApplicationResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}

	apiPath, err := clerk.JoinPath(oauthApplicationsPath, state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Unable to delete OAuth application", err.Error())
		return
	}
	if err := r.backend.Call(ctx, clerk.NewAPIRequest(http.MethodDelete, apiPath), &clerk.DeletedResource{}); err != nil && !isClerkNotFound(err) {
		resp.Diagnostics.AddError(
			"Unable to delete OAuth application",
			fmt.Sprintf("Could not delete OAuth application ID %s: %s", state.ID.ValueString(), err.Error()),
		)
		return
	}
	tflog.Debug(ctx, "Deleted OAuth application", map[string]any{"id": state.ID.ValueString()})
}

func (r *OAuthApplicationResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (r *OAuthApplicationResource) get(ctx context.Context, id string) (*oauthApplication, error) {
	apiPath, err := clerk.JoinPath(oauthApplicationsPath, id)
	if err != nil {
		return nil, err
	}
	app := &oauthApplication{}
	if err := r.backend.Call(ctx, clerk.NewAPIRequest(http.MethodGet, apiPath), app); err != nil {
		return nil, err
	}
	return app, nil
}

// buildOAuthApplicationParams builds the POST (update=false) or PATCH
// (update=true) body from the plan. Unknown values are left out.
func buildOAuthApplicationParams(ctx context.Context, plan *OAuthApplicationResourceModel, update bool) (*oauthApplicationParams, diag.Diagnostics) {
	var diags diag.Diagnostics
	params := &oauthApplicationParams{Name: clerk.String(plan.Name.ValueString())}

	if known(plan.RedirectURIs) {
		uris := []string{}
		diags.Append(plan.RedirectURIs.ElementsAs(ctx, &uris, false)...)
		params.RedirectURIs = &uris
	} else if known(plan.CallbackURL) {
		params.CallbackURL = clerk.String(plan.CallbackURL.ValueString())
	}
	if known(plan.Scopes) {
		scopes := plan.Scopes.ValueString()
		if update {
			// Clerk rejects a PATCH whose scope set omits offline_access.
			scopes = withImplicitOAuthScopes(scopes)
		}
		params.Scopes = clerk.String(scopes)
	}
	if known(plan.ConsentScreenEnabled) {
		params.ConsentScreenEnabled = clerk.Bool(plan.ConsentScreenEnabled.ValueBool())
	}
	if known(plan.PKCERequired) {
		params.PKCERequired = clerk.Bool(plan.PKCERequired.ValueBool())
	}
	if known(plan.DeviceAuthorizationGrantEnabled) {
		params.DeviceAuthorizationGrantEnabled = clerk.Bool(plan.DeviceAuthorizationGrantEnabled.ValueBool())
	}
	return params, diags
}

func known(v interface {
	IsNull() bool
	IsUnknown() bool
}) bool {
	return !v.IsNull() && !v.IsUnknown()
}

// mapOAuthApplicationToModel copies the API object into the model. It never
// touches client_secret, which the API returns only on creation.
func mapOAuthApplicationToModel(ctx context.Context, app *oauthApplication, model *OAuthApplicationResourceModel) diag.Diagnostics {
	var diags diag.Diagnostics
	model.ID = types.StringValue(app.ID)
	model.Name = types.StringValue(app.Name)
	model.CallbackURL = types.StringValue(app.CallbackURL)
	uris := app.RedirectURIs
	if uris == nil {
		uris = []string{}
	}
	model.RedirectURIs, diags = types.SetValueFrom(ctx, types.StringType, uris)
	// Semantic equality keeps the configured spelling when only order,
	// duplicates or offline_access differ.
	model.Scopes = NewOAuthScopesValue(app.Scopes)
	model.Public = types.BoolValue(app.Public)
	model.ConsentScreenEnabled = types.BoolValue(app.ConsentScreenEnabled)
	model.PKCERequired = types.BoolValue(app.PKCERequired)
	model.DeviceAuthorizationGrantEnabled = types.BoolValue(app.DeviceAuthorizationGrantEnabled)
	model.ClientID = types.StringValue(app.ClientID)
	model.DiscoveryURL = types.StringValue(app.DiscoveryURL)
	model.AuthorizeURL = types.StringValue(app.AuthorizeURL)
	model.TokenFetchURL = types.StringValue(app.TokenFetchURL)
	model.UserInfoURL = types.StringValue(app.UserInfoURL)
	model.TokenIntrospectionURL = types.StringValue(app.TokenIntrospectionURL)
	model.CreatedAt = types.StringValue(millisToRFC3339(app.CreatedAt))
	model.UpdatedAt = types.StringValue(millisToRFC3339(app.UpdatedAt))
	return diags
}

// isClerkNotFound reports whether err is a Clerk API 404.
func isClerkNotFound(err error) bool {
	var apiErr *clerk.APIErrorResponse
	return errors.As(err, &apiErr) && apiErr.HTTPStatusCode == http.StatusNotFound
}
