package runtimecli

import (
	"io"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/native"
	"github.com/fairly-certain/somewhere/runtime/internal/workvpn/placement"
)

func TestApplyVPNConfigToNativeSettingsHonorsTailnetShareFalse(t *testing.T) {
	var s native.Settings
	applyVPNConfigToNativeSettings(config.VPN{TailnetShare: true}, &s)
	if !s.ShareOnTailnet() {
		t.Fatal("TailnetShare=true should keep ShareOnTailnet enabled")
	}

	applyVPNConfigToNativeSettings(config.VPN{
		TailnetShare: false,
		LocalDNSAddr: "127.0.0.1:1053",
	}, &s)
	if s.ShareOnTailnet() {
		t.Fatal("TailnetShare=false should disable ShareOnTailnet")
	}
	if got := s.EffectiveLocalDNSAddr(); got != "127.0.0.1:1053" {
		t.Fatalf("EffectiveLocalDNSAddr = %q, want 127.0.0.1:1053", got)
	}
}

func TestActiveStepsSkipsTailscaleSplitDNSWhenLocalOnly(t *testing.T) {
	localOnly := &vpnOptions{
		options: &globalOptions{
			config: config.Config{
				VPN: config.VPN{
					Placement:    "native",
					TailnetShare: false,
					Guards:       "off",
				},
			},
		},
	}
	steps := localOnly.activeSteps(io.Discard, placement.Native)
	for _, st := range steps {
		if st.name == "split DNS" {
			t.Fatalf("expected split DNS step to be skipped when tailnet_share=false, got steps %v", steps)
		}
	}

	shared := &vpnOptions{
		options: &globalOptions{
			config: config.Config{
				VPN: config.VPN{
					Placement:    "native",
					TailnetShare: true,
					Guards:       "off",
				},
			},
		},
	}
	hasSplitDNS := false
	for _, st := range shared.activeSteps(io.Discard, placement.Native) {
		if st.name == "split DNS" {
			hasSplitDNS = true
		}
	}
	if !hasSplitDNS {
		t.Fatal("expected split DNS step when tailnet_share=true")
	}
}
