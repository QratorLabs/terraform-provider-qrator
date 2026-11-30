package provider

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func TestParseCDNIPs(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    []string
		wantErr string
	}{
		// Example result from the cdn_ips_get method documentation.
		{"object with IPv4", `{"IPv4":["192.0.2.18/32","198.51.100.0/24"]}`, []string{"192.0.2.18/32", "198.51.100.0/24"}, ""},
		{"families flattened in sorted key order", `{"IPv6":["2001:db8::/48"],"IPv4":["192.0.2.18/32"]}`, []string{"192.0.2.18/32", "2001:db8::/48"}, ""},
		{"plain array is accepted", `["192.0.2.1","192.0.2.2"]`, []string{"192.0.2.1", "192.0.2.2"}, ""},
		{"whitespace around array", " \n[\"192.0.2.1\"] ", []string{"192.0.2.1"}, ""},
		{"empty object", `{}`, []string{}, ""},
		{"null", `null`, []string{}, ""},
		{"family with empty list", `{"IPv4":[]}`, []string{}, ""},
		{"unexpected value type", `{"IPv4":"192.0.2.1"}`, nil, `body: {"IPv4":"192.0.2.1"}`},
		{"not json object or array", `"192.0.2.1"`, nil, "unexpected response format"},
		{"array of non-strings", `[1,2]`, nil, "unexpected response format"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseCDNIPs([]byte(tc.raw))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestParseCDNIPsErrorTruncatesLongBody(t *testing.T) {
	_, err := parseCDNIPs([]byte(`"` + strings.Repeat("x", 1000) + `"`))
	if err == nil {
		t.Fatal("expected an error")
	}
	if len(err.Error()) > 600 {
		t.Fatalf("error not truncated: %d bytes", len(err.Error()))
	}
}

// End to end through Read with the real result shape and region parameter.
func TestCDNIPsDataSourceRead(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name       string
		region     interface{} // nil = not set
		wantParams interface{}
	}{
		{"region ru", "ru", "ru"},
		{"region global", "global", "global"},
		{"default region", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mc := newMockClient().OnRaw("/request/cdn/7", "cdn_ips_get",
				[]byte(`{"IPv4":["192.0.2.18/32","198.51.100.0/24"]}`))
			d := &CDNIPsDataSource{client: mc}

			var sch datasource.SchemaResponse
			d.Schema(ctx, datasource.SchemaRequest{}, &sch)
			ot := sch.Schema.Type().TerraformType(ctx).(tftypes.Object)
			cfg := tftypes.NewValue(ot, map[string]tftypes.Value{
				"domain_id": tftypes.NewValue(tftypes.Number, 7),
				"region":    tftypes.NewValue(tftypes.String, tc.region),
				"ips":       tftypes.NewValue(ot.AttributeTypes["ips"], nil),
			})
			resp := datasource.ReadResponse{State: tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(ot, nil)}}
			d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: sch.Schema, Raw: cfg}}, &resp)
			if resp.Diagnostics.HasError() {
				t.Fatalf("unexpected diagnostics: %v", resp.Diagnostics)
			}

			var model CDNIPsModel
			if diags := resp.State.Get(ctx, &model); diags.HasError() {
				t.Fatalf("state: %v", diags)
			}
			var ips []string
			model.IPs.ElementsAs(ctx, &ips, false)
			if !reflect.DeepEqual(ips, []string{"192.0.2.18/32", "198.51.100.0/24"}) {
				t.Fatalf("ips = %v", ips)
			}
			if len(mc.calls) != 1 || !reflect.DeepEqual(mc.calls[0].Params, tc.wantParams) {
				t.Fatalf("calls = %+v, want params %v", mc.calls, tc.wantParams)
			}
		})
	}
}
