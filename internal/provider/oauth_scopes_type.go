package provider

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types/basetypes"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// oauthImplicitScopes are scopes Clerk adds to every OAuth application's
// scope ceiling on its own. A PATCH that omits them is rejected.
var oauthImplicitScopes = []string{"offline_access"}

// normalizeOAuthScopes returns the sorted, de-duplicated scope set of a
// space-separated scope string, with the implicit scopes added.
func normalizeOAuthScopes(s string) []string {
	seen := map[string]bool{}
	for _, f := range strings.Fields(s) {
		seen[f] = true
	}
	for _, f := range oauthImplicitScopes {
		seen[f] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// withImplicitOAuthScopes returns s with any missing implicit scope appended,
// keeping the caller's order.
func withImplicitOAuthScopes(s string) string {
	fields := strings.Fields(s)
	have := map[string]bool{}
	for _, f := range fields {
		have[f] = true
	}
	for _, f := range oauthImplicitScopes {
		if !have[f] {
			fields = append(fields, f)
		}
	}
	return strings.Join(fields, " ")
}

var (
	_ basetypes.StringTypable                    = OAuthScopesType{}
	_ basetypes.StringValuableWithSemanticEquals = OAuthScopesValue{}
)

// OAuthScopesType is a string type for a space-separated OAuth scope list.
// Two values are semantically equal when they hold the same scopes in any
// order, ignoring duplicates and the scopes Clerk adds implicitly.
type OAuthScopesType struct {
	basetypes.StringType
}

func (t OAuthScopesType) Equal(o attr.Type) bool {
	other, ok := o.(OAuthScopesType)
	if !ok {
		return false
	}
	return t.StringType.Equal(other.StringType)
}

func (t OAuthScopesType) String() string { return "OAuthScopesType" }

func (t OAuthScopesType) ValueFromString(_ context.Context, in basetypes.StringValue) (basetypes.StringValuable, diag.Diagnostics) {
	return OAuthScopesValue{StringValue: in}, nil
}

func (t OAuthScopesType) ValueFromTerraform(ctx context.Context, in tftypes.Value) (attr.Value, error) {
	attrValue, err := t.StringType.ValueFromTerraform(ctx, in)
	if err != nil {
		return nil, err
	}
	stringValue, ok := attrValue.(basetypes.StringValue)
	if !ok {
		return nil, fmt.Errorf("unexpected value type of %T", attrValue)
	}
	return OAuthScopesValue{StringValue: stringValue}, nil
}

func (t OAuthScopesType) ValueType(_ context.Context) attr.Value { return OAuthScopesValue{} }

// OAuthScopesValue is the value of an OAuthScopesType attribute.
type OAuthScopesValue struct {
	basetypes.StringValue
}

func NewOAuthScopesValue(s string) OAuthScopesValue {
	return OAuthScopesValue{StringValue: basetypes.NewStringValue(s)}
}

func (v OAuthScopesValue) Type(_ context.Context) attr.Type { return OAuthScopesType{} }

func (v OAuthScopesValue) Equal(o attr.Value) bool {
	other, ok := o.(OAuthScopesValue)
	if !ok {
		return false
	}
	return v.StringValue.Equal(other.StringValue)
}

func (v OAuthScopesValue) StringSemanticEquals(_ context.Context, newValuable basetypes.StringValuable) (bool, diag.Diagnostics) {
	var diags diag.Diagnostics
	newValue, ok := newValuable.(OAuthScopesValue)
	if !ok {
		diags.AddError("Semantic Equality Check Error", fmt.Sprintf("Expected OAuthScopesValue, got %T", newValuable))
		return false, diags
	}
	a := normalizeOAuthScopes(v.ValueString())
	b := normalizeOAuthScopes(newValue.ValueString())
	return strings.Join(a, " ") == strings.Join(b, " "), diags
}
