package provider

import (
	"context"
	"net/http"
	"time"

	"github.com/clerk/clerk-sdk-go/v2"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
)

const instanceSettingsPath = "/instance"

var (
	_ resource.Resource                = &InstanceSettingsResource{}
	_ resource.ResourceWithConfigure   = &InstanceSettingsResource{}
	_ resource.ResourceWithImportState = &InstanceSettingsResource{}
)

func NewInstanceSettingsResource() resource.Resource {
	return &InstanceSettingsResource{}
}

// InstanceSettingsResource manages the instance-wide settings of
// PATCH /v1/instance in the Backend API.
type InstanceSettingsResource struct {
	backend clerk.Backend
}

type InstanceSettingsResourceModel struct {
	ID                     types.String `tfsdk:"id"`
	EnvironmentType        types.String `tfsdk:"environment_type"`
	SupportEmail           types.String `tfsdk:"support_email"`
	HIBP                   types.Bool   `tfsdk:"hibp"`
	TestMode               types.Bool   `tfsdk:"test_mode"`
	URLBasedSessionSyncing types.Bool   `tfsdk:"url_based_session_syncing"`
	AllowedOrigins         types.Set    `tfsdk:"allowed_origins"`
}

// instanceObject is the subset of GET /v1/instance the resource reads.
type instanceObject struct {
	clerk.APIResource
	ID              string   `json:"id"`
	EnvironmentType string   `json:"environment_type"`
	AllowedOrigins  []string `json:"allowed_origins"`
}

type updateInstanceSettingsParams struct {
	clerk.APIParams
	SupportEmail           *string   `json:"support_email,omitempty"`
	HIBP                   *bool     `json:"hibp,omitempty"`
	TestMode               *bool     `json:"test_mode,omitempty"`
	URLBasedSessionSyncing *bool     `json:"url_based_session_syncing,omitempty"`
	AllowedOrigins         *[]string `json:"allowed_origins,omitempty"`
}

func (r *InstanceSettingsResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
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
			"The clerk_instance_settings resource requires an api_key. Set it in the provider configuration or via the CLERK_API_KEY environment variable.",
		)
		return
	}
	r.backend = newClerkBackend(data.APIKey)
}

func (r *InstanceSettingsResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_instance_settings"
}

func (r *InstanceSettingsResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	const notReadBack = " Clerk's Backend API does not return this setting, so changes made outside Terraform are not detected. Removing the attribute leaves the instance's value as it is."
	resp.Schema = schema.Schema{
		Description: "Manages instance-wide settings of the Clerk instance behind `api_key`, through the Backend API (`PATCH /v1/instance`). " +
			"This is a singleton: only the attributes set in the configuration are sent, and destroying the resource only removes it from state.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:      true,
				Description:   "The Clerk instance ID.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"environment_type": schema.StringAttribute{
				Computed:      true,
				Description:   "The instance's environment type, such as `development` or `production`.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"support_email": schema.StringAttribute{
				Optional:    true,
				Description: "Contact email shown to users in Clerk's components when they need support. Set to `\"\"` to clear it." + notReadBack,
			},
			"hibp": schema.BoolAttribute{
				Optional:    true,
				Description: "Whether passwords are checked against the Have I Been Pwned breach database." + notReadBack,
			},
			"test_mode": schema.BoolAttribute{
				Optional:    true,
				Description: "Whether test email addresses and phone numbers are accepted. Clerk defaults to `true` on development instances." + notReadBack,
			},
			"url_based_session_syncing": schema.BoolAttribute{
				Optional:    true,
				Description: "Whether a development instance syncs sessions through the URL instead of third-party cookies." + notReadBack,
			},
			"allowed_origins": schema.SetAttribute{
				Optional:    true,
				Computed:    true,
				ElementType: types.StringType,
				Description: "Extra origins allowed to call the instance, for browser extensions, Electron or Capacitor apps. Set to `[]` to remove all; removing the attribute keeps the current list.",
			},
		},
	}
}

func (r *InstanceSettingsResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.apply(ctx, req.Config, &resp.State, &resp.Diagnostics)
}

func (r *InstanceSettingsResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.apply(ctx, req.Config, &resp.State, &resp.Diagnostics)
}

// apply PATCHes the attributes set in the configuration, then reads the
// instance back. The request is built from the configuration rather than the
// plan so that a removed attribute is not sent again.
func (r *InstanceSettingsResource) apply(ctx context.Context, config tfsdk.Config, state *tfsdk.State, diags *diag.Diagnostics) {
	var model InstanceSettingsResourceModel
	diags.Append(config.Get(ctx, &model)...)
	if diags.HasError() {
		return
	}

	params := &updateInstanceSettingsParams{}
	send := false
	if known(model.SupportEmail) {
		params.SupportEmail = clerk.String(model.SupportEmail.ValueString())
		send = true
	}
	if known(model.HIBP) {
		params.HIBP = clerk.Bool(model.HIBP.ValueBool())
		send = true
	}
	if known(model.TestMode) {
		params.TestMode = clerk.Bool(model.TestMode.ValueBool())
		send = true
	}
	if known(model.URLBasedSessionSyncing) {
		params.URLBasedSessionSyncing = clerk.Bool(model.URLBasedSessionSyncing.ValueBool())
		send = true
	}
	if known(model.AllowedOrigins) {
		origins := []string{}
		diags.Append(model.AllowedOrigins.ElementsAs(ctx, &origins, false)...)
		params.AllowedOrigins = &origins
		send = true
	}
	if diags.HasError() {
		return
	}

	if send {
		apiReq := clerk.NewAPIRequest(http.MethodPatch, instanceSettingsPath)
		apiReq.SetParams(params)
		if err := r.backend.Call(ctx, apiReq, &clerk.APIResource{}); err != nil {
			diags.AddError("Unable to update instance settings", err.Error())
			return
		}
	}

	inst, err := r.getAfterWrite(ctx, params.AllowedOrigins)
	if err != nil {
		diags.AddError("Unable to read instance settings", err.Error())
		return
	}
	diags.Append(mapInstanceToModel(ctx, inst, &model)...)
	diags.Append(state.Set(ctx, &model)...)
	tflog.Debug(ctx, "Applied instance settings", map[string]any{"id": inst.ID})
}

// instanceReadAfterWriteTimeout bounds how long getAfterWrite waits for
// GET /v1/instance to reflect a PATCH, and how often it polls. Tests shorten them.
var (
	instanceReadAfterWriteTimeout = 30 * time.Second
	instanceReadAfterWritePoll    = 2 * time.Second
)

// getAfterWrite reads the instance after a PATCH. GET /v1/instance can return
// the previous allowed_origins for several seconds after a successful PATCH,
// so when origins were sent it polls until the read matches them. If the read
// still lags at the timeout, the sent value is used: Clerk accepted it.
func (r *InstanceSettingsResource) getAfterWrite(ctx context.Context, sentOrigins *[]string) (*instanceObject, error) {
	deadline := time.Now().Add(instanceReadAfterWriteTimeout)
	for {
		inst, err := r.get(ctx)
		if err != nil || sentOrigins == nil || sameStringSet(inst.AllowedOrigins, *sentOrigins) {
			return inst, err
		}
		if time.Now().After(deadline) {
			tflog.Warn(ctx, "GET /v1/instance still returns the previous allowed_origins; storing the value sent")
			inst.AllowedOrigins = *sentOrigins
			return inst, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(instanceReadAfterWritePoll):
		}
	}
}

func sameStringSet(a, b []string) bool {
	set := map[string]bool{}
	for _, s := range a {
		set[s] = true
	}
	other := map[string]bool{}
	for _, s := range b {
		if !set[s] {
			return false
		}
		other[s] = true
	}
	return len(set) == len(other)
}

func (r *InstanceSettingsResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var model InstanceSettingsResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &model)...)
	if resp.Diagnostics.HasError() {
		return
	}
	inst, err := r.get(ctx)
	if err != nil {
		resp.Diagnostics.AddError("Unable to read instance settings", err.Error())
		return
	}
	resp.Diagnostics.Append(mapInstanceToModel(ctx, inst, &model)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}

func (r *InstanceSettingsResource) Delete(ctx context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
	tflog.Debug(ctx, "Removing instance settings from state; the instance keeps its settings")
}

func (r *InstanceSettingsResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (r *InstanceSettingsResource) get(ctx context.Context) (*instanceObject, error) {
	inst := &instanceObject{}
	if err := r.backend.Call(ctx, clerk.NewAPIRequest(http.MethodGet, instanceSettingsPath), inst); err != nil {
		return nil, err
	}
	return inst, nil
}

func mapInstanceToModel(ctx context.Context, inst *instanceObject, model *InstanceSettingsResourceModel) diag.Diagnostics {
	model.ID = types.StringValue(inst.ID)
	model.EnvironmentType = types.StringValue(inst.EnvironmentType)
	origins := inst.AllowedOrigins
	if origins == nil {
		origins = []string{}
	}
	var diags diag.Diagnostics
	model.AllowedOrigins, diags = types.SetValueFrom(ctx, types.StringType, origins)
	return diags
}
