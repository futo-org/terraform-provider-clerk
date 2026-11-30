package provider

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/clerk/clerk-sdk-go/v2"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var (
	_ datasource.DataSource              = &InstanceDomainDataSource{}
	_ datasource.DataSourceWithConfigure = &InstanceDomainDataSource{}
)

func NewInstanceDomainDataSource() datasource.DataSource {
	return &InstanceDomainDataSource{}
}

// InstanceDomainDataSource reads one domain of the instance behind api_key
// from the Backend API's GET /v1/domains.
type InstanceDomainDataSource struct {
	backend clerk.Backend
}

type InstanceDomainDataSourceModel struct {
	ID                types.String `tfsdk:"id"`
	Name              types.String `tfsdk:"name"`
	IsSatellite       types.Bool   `tfsdk:"is_satellite"`
	FrontendAPIURL    types.String `tfsdk:"frontend_api_url"`
	Issuer            types.String `tfsdk:"issuer"`
	AccountsPortalURL types.String `tfsdk:"accounts_portal_url"`
	ProxyURL          types.String `tfsdk:"proxy_url"`
	DevelopmentOrigin types.String `tfsdk:"development_origin"`
	CNAMETargets      types.List   `tfsdk:"cname_targets"`
	DNSTargets        types.List   `tfsdk:"dns_targets"`
}

type instanceDomain struct {
	ID                string  `json:"id"`
	Name              string  `json:"name"`
	IsSatellite       bool    `json:"is_satellite"`
	FrontendAPIURL    string  `json:"frontend_api_url"`
	AccountsPortalURL *string `json:"accounts_portal_url"`
	ProxyURL          *string `json:"proxy_url"`
	DevelopmentOrigin string  `json:"development_origin"`
	CNAMETargets      []struct {
		Host     string `json:"host"`
		Value    string `json:"value"`
		Required bool   `json:"required"`
	} `json:"cname_targets"`
	DNSTargets []struct {
		Host                  string `json:"host"`
		Value                 string `json:"value"`
		RecordType            string `json:"record_type"`
		Required              bool   `json:"required"`
		AutomationDisposition string `json:"automation_disposition"`
	} `json:"dns_targets"`
}

type instanceDomainList struct {
	clerk.APIResource
	Data       []instanceDomain `json:"data"`
	TotalCount int64            `json:"total_count"`
}

var cnameTargetAttrTypes = map[string]attr.Type{
	"host":     types.StringType,
	"value":    types.StringType,
	"required": types.BoolType,
}

var dnsTargetAttrTypes = map[string]attr.Type{
	"host":                   types.StringType,
	"value":                  types.StringType,
	"record_type":            types.StringType,
	"required":               types.BoolType,
	"automation_disposition": types.StringType,
}

func (d *InstanceDomainDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_instance_domain"
}

func (d *InstanceDomainDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	computed := func(description string) schema.StringAttribute {
		return schema.StringAttribute{Computed: true, Description: description}
	}
	resp.Schema = schema.Schema{
		Description: "Reads a domain of the Clerk instance behind `api_key` through the Backend API (`GET /v1/domains`): its Frontend API URL, which is the OIDC issuer, and the DNS records Clerk needs. " +
			"Without `name`, it returns the instance's primary (non-satellite) domain.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				Optional:    true,
				Computed:    true,
				Description: "Domain name to look up, such as `example.com`. Required only when the instance has more than one non-satellite domain, as a production instance moved from its Clerk-provided domain to a custom one does.",
			},
			"id":                  computed("Domain ID."),
			"is_satellite":        schema.BoolAttribute{Computed: true, Description: "Whether this is a satellite domain."},
			"frontend_api_url":    computed("Clerk Frontend API URL for this domain, such as `https://clerk.example.com`."),
			"issuer":              computed("OIDC issuer of the instance's OAuth/OIDC provider. Same value as `frontend_api_url`; the discovery document is at `<issuer>/.well-known/openid-configuration`."),
			"accounts_portal_url": computed("Account Portal URL. Empty for satellite domains."),
			"proxy_url":           computed("Proxy URL, when the Frontend API is served through a proxy."),
			"development_origin":  computed("Development origin, for development instances."),
			"cname_targets": schema.ListNestedAttribute{
				Computed:    true,
				Description: "Legacy CNAME-only DNS records Clerk needs for this domain. Prefer `dns_targets`.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"host":     computed("Record name."),
					"value":    computed("CNAME target."),
					"required": schema.BoolAttribute{Computed: true, Description: "Whether the record is required for the domain to be deployed."},
				}},
			},
			"dns_targets": schema.ListNestedAttribute{
				Computed:    true,
				Description: "All DNS records (CNAME and TXT) Clerk needs for this domain.",
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"host":                   computed("Record name."),
					"value":                  computed("Record value."),
					"record_type":            computed("Record type: `CNAME` or `TXT`."),
					"required":               schema.BoolAttribute{Computed: true, Description: "Whether the record is required for the domain to be deployed."},
					"automation_disposition": computed("Clerk's view of the record: `already_satisfied`, `safe_to_create` or `manual_resolution_required`. Empty when Clerk does not report it."),
				}},
			},
		},
	}
}

func (d *InstanceDomainDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	data, ok := req.ProviderData.(ProviderData)
	if !ok {
		resp.Diagnostics.AddError(
			"Unexpected Data Source Configure Type",
			"Expected ProviderData, got something else. Please report this issue.",
		)
		return
	}
	if data.APIKey == "" {
		resp.Diagnostics.AddError(
			"Missing Clerk API Key",
			"The clerk_instance_domain data source requires an api_key. Set it in the provider configuration or via the CLERK_API_KEY environment variable.",
		)
		return
	}
	d.backend = newClerkBackend(data.APIKey)
}

func (d *InstanceDomainDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var config InstanceDomainDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &config)...)
	if resp.Diagnostics.HasError() {
		return
	}

	list := &instanceDomainList{}
	if err := d.backend.Call(ctx, clerk.NewAPIRequest(http.MethodGet, "/domains"), list); err != nil {
		resp.Diagnostics.AddError("Unable to list instance domains", err.Error())
		return
	}

	dom, err := selectInstanceDomain(list.Data, config.Name.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Unable to select instance domain", err.Error())
		return
	}

	model, diags := mapInstanceDomainToDataModel(ctx, dom)
	resp.Diagnostics.Append(diags...)
	resp.Diagnostics.Append(resp.State.Set(ctx, &model)...)
}

// selectInstanceDomain returns the domain called name, or the only
// non-satellite domain when name is empty.
func selectInstanceDomain(domains []instanceDomain, name string) (*instanceDomain, error) {
	names := make([]string, 0, len(domains))
	for _, dom := range domains {
		names = append(names, dom.Name)
	}
	if name != "" {
		for i := range domains {
			if strings.EqualFold(domains[i].Name, name) {
				return &domains[i], nil
			}
		}
		return nil, fmt.Errorf("the instance has no domain named %q; its domains are: %s", name, strings.Join(names, ", "))
	}
	var primary []*instanceDomain
	for i := range domains {
		if !domains[i].IsSatellite {
			primary = append(primary, &domains[i])
		}
	}
	switch len(primary) {
	case 1:
		return primary[0], nil
	case 0:
		return nil, fmt.Errorf("the instance has no non-satellite domain; its domains are: %s", strings.Join(names, ", "))
	default:
		return nil, fmt.Errorf("the instance has several non-satellite domains; set name to one of: %s", strings.Join(names, ", "))
	}
}

func mapInstanceDomainToDataModel(ctx context.Context, dom *instanceDomain) (InstanceDomainDataSourceModel, diag.Diagnostics) {
	var diags diag.Diagnostics
	deref := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	m := InstanceDomainDataSourceModel{
		ID:                types.StringValue(dom.ID),
		Name:              types.StringValue(dom.Name),
		IsSatellite:       types.BoolValue(dom.IsSatellite),
		FrontendAPIURL:    types.StringValue(dom.FrontendAPIURL),
		Issuer:            types.StringValue(dom.FrontendAPIURL),
		AccountsPortalURL: types.StringValue(deref(dom.AccountsPortalURL)),
		ProxyURL:          types.StringValue(deref(dom.ProxyURL)),
		DevelopmentOrigin: types.StringValue(dom.DevelopmentOrigin),
	}

	cnames := make([]attr.Value, 0, len(dom.CNAMETargets))
	for _, c := range dom.CNAMETargets {
		v, dd := types.ObjectValue(cnameTargetAttrTypes, map[string]attr.Value{
			"host": types.StringValue(c.Host), "value": types.StringValue(c.Value), "required": types.BoolValue(c.Required),
		})
		diags.Append(dd...)
		cnames = append(cnames, v)
	}
	var dd diag.Diagnostics
	m.CNAMETargets, dd = types.ListValue(types.ObjectType{AttrTypes: cnameTargetAttrTypes}, cnames)
	diags.Append(dd...)

	dns := make([]attr.Value, 0, len(dom.DNSTargets))
	for _, t := range dom.DNSTargets {
		v, dd := types.ObjectValue(dnsTargetAttrTypes, map[string]attr.Value{
			"host": types.StringValue(t.Host), "value": types.StringValue(t.Value), "record_type": types.StringValue(t.RecordType),
			"required": types.BoolValue(t.Required), "automation_disposition": types.StringValue(t.AutomationDisposition),
		})
		diags.Append(dd...)
		dns = append(dns, v)
	}
	m.DNSTargets, dd = types.ListValue(types.ObjectType{AttrTypes: dnsTargetAttrTypes}, dns)
	diags.Append(dd...)
	return m, diags
}
