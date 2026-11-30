package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/qratorlabs/terraform-provider-qrator/internal/client"
)

var _ datasource.DataSource = &CDNIPsDataSource{}
var _ datasource.DataSourceWithConfigure = &CDNIPsDataSource{}

type CDNIPsDataSource struct {
	client client.QratorClientAPI
}

type CDNIPsModel struct {
	DomainID types.Int64  `tfsdk:"domain_id"`
	Region   types.String `tfsdk:"region"`
	IPs      types.List   `tfsdk:"ips"`
}

func NewCDNIPsDataSource() datasource.DataSource {
	return &CDNIPsDataSource{}
}

func (d *CDNIPsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_cdn_ips"
}

func (d *CDNIPsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Returns the IP networks of CDN caching servers for a given CDN domain.",
		Attributes: map[string]schema.Attribute{
			"domain_id": schema.Int64Attribute{
				Required:    true,
				Description: "The ID of the CDN domain.",
			},
			"region": schema.StringAttribute{
				Optional:    true,
				Description: `CDN region to query: "ru", "global", or omit for the default region ("ru").`,
				Validators: []validator.String{
					stringvalidator.OneOf("ru", "global"),
				},
			},
			"ips": schema.ListAttribute{
				Computed:    true,
				ElementType: types.StringType,
				Description: "IP networks of CDN caching servers in CIDR notation (for example 192.0.2.18/32), IPv4 and IPv6 combined.",
			},
		},
	}
}

func (d *CDNIPsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData == nil {
		return
	}
	c, ok := req.ProviderData.(*client.QratorClient)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data type",
			fmt.Sprintf("Expected *client.QratorClient, got %T", req.ProviderData))
		return
	}
	d.client = c
}

func (d *CDNIPsDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data CDNIPsModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	apiPath := fmt.Sprintf("/request/cdn/%d", data.DomainID.ValueInt64())

	var params interface{}
	if !data.Region.IsNull() && !data.Region.IsUnknown() {
		params = data.Region.ValueString()
	}

	raw, err := d.client.MakeRequest(ctx, apiPath, "cdn_ips_get", params)
	if err != nil {
		resp.Diagnostics.AddError("Failed to fetch CDN IPs", err.Error())
		return
	}

	ips, err := parseCDNIPs(raw)
	if err != nil {
		resp.Diagnostics.AddError("Failed to parse CDN IPs response", err.Error())
		return
	}

	list, diags := types.ListValueFrom(ctx, types.StringType, ips)
	resp.Diagnostics.Append(diags...)
	if resp.Diagnostics.HasError() {
		return
	}
	data.IPs = list

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

// parseCDNIPs flattens the cdn_ips_get result into a list of addresses.
//
// The API returns the contents of its CDN seeds file: an object keyed by
// address family whose values are lists of networks, e.g.
//
//	{"IPv4": ["192.0.2.18/32", "198.51.100.0/24"]}
//
// (the method description calls it a "list", the actual result is an object).
// Families are flattened in sorted key order, entries keep their order within a
// family, so the output is stable. A plain JSON array is accepted too. Any
// other shape is an error that includes the (truncated) response body, so an
// unexpected format is visible instead of silently losing addresses.
func parseCDNIPs(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)

	if len(trimmed) > 0 && trimmed[0] == '[' {
		var list []string
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("unexpected response format: %w; body: %s", err, truncateForError(trimmed))
		}
		return list, nil
	}

	var byFamily map[string][]string
	if err := json.Unmarshal(trimmed, &byFamily); err != nil {
		return nil, fmt.Errorf("unexpected response format: %w; body: %s", err, truncateForError(trimmed))
	}

	families := make([]string, 0, len(byFamily))
	for family := range byFamily {
		families = append(families, family)
	}
	sort.Strings(families)

	ips := []string{}
	for _, family := range families {
		ips = append(ips, byFamily[family]...)
	}
	return ips, nil
}

func truncateForError(b []byte) string {
	const max = 300
	if len(b) > max {
		return string(b[:max]) + "..."
	}
	return string(b)
}
