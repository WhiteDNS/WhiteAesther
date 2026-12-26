package filternet

import (
	"context"
	"testing"
)

func TestDisableRemoteRegionFetchUsesInlineOrBuiltinGlobal(t *testing.T) {
	pn, err := NewProbeNet("", "", nil, nil)
	if err != nil {
		t.Fatalf("NewProbeNet: %v", err)
	}
	rc, src := LoadRegionConfig(context.Background(), pn, Options{
		Region:                   "ir",
		DisableRemoteRegionFetch: true,
	})
	if src != "builtin_global_offline" {
		t.Fatalf("expected builtin_global_offline, got %s", src)
	}
	if rc == nil || rc.Region != "ir" {
		t.Fatalf("unexpected region config: %+v", rc)
	}

	inline := []byte(`{"region":"ir","label_en":"Iran Test","domestic_tier_host":"example.com","domestic_download":[{"provider":"Test","host":"example.com","fallback":"192.0.2.1","path":"/","port":443,"use_tls":true}]}`)
	rc2, src2 := LoadRegionConfig(context.Background(), pn, Options{
		Region:                   "ir",
		RegionConfigJSON:         inline,
		DisableRemoteRegionFetch: true,
	})
	if src2 != "inline_json" {
		t.Fatalf("expected inline_json, got %s", src2)
	}
	if rc2.LabelEN != "Iran Test" {
		t.Fatalf("expected Iran Test, got %s", rc2.LabelEN)
	}
}
