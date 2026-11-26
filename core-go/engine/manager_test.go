package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/shivam098/one-dot/core-go/doh"
	"github.com/shivam098/one-dot/core-go/proxy"
)

func TestMobileConfigGeneration(t *testing.T) {
	xml := RenderAppleMobileConfig(doh.FamilyMalware)
	if !strings.Contains(xml, "https://security.cloudflare-dns.com/dns-query") {
		t.Fatalf("expected malware DoH endpoint in mobileconfig")
	}
	if !strings.Contains(xml, "<string>1.1.1.2</string>") {
		t.Fatalf("expected 1.1.1.2 bootstrap IP in mobileconfig")
	}
}

func TestLiveDPIModeAndWARPTunnel(t *testing.T) {
	tmp := t.TempDir()
	mgr := NewManager(tmp)
	defer mgr.Disconnect()

	// 1. Verify Local DPI/SNI Bypass + 1.1.1.1 DoH mode
	ctx1, cancel1 := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel1()
	snapDPI, err := mgr.Connect(ctx1, ConnectConfig{
		Mode:        proxy.ModeDPI,
		Family:      doh.FamilyOff,
		SystemProxy: false,
	})
	if err != nil {
		t.Fatalf("DPI mode connect failed: %v", err)
	}
	if snapDPI.State != "connected" || snapDPI.Trace == nil || snapDPI.Trace.Colo == "" {
		t.Fatalf("unexpected DPI status snapshot: %+v", snapDPI)
	}

	// 2. Verify Full Cloudflare WARP WireGuard Tunnel mode (warp=on!)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel2()
	snapWARP, err := mgr.Connect(ctx2, ConnectConfig{
		Mode:        proxy.ModeWARP,
		Family:      doh.FamilyOff,
		SystemProxy: false,
	})
	if err != nil {
		t.Fatalf("WARP mode connect failed: %v", err)
	}
	if snapWARP.State != "connected" {
		t.Fatalf("expected connected state, got %s", snapWARP.State)
	}
	if snapWARP.Trace == nil {
		t.Fatalf("expected live Cloudflare trace over WARP tunnel")
	}
	if snapWARP.Trace.WARPState != "on" && snapWARP.Trace.WARPState != "plus" {
		t.Fatalf("expected Cloudflare trace warp=on through tunnel, got warp=%q (%+v)", snapWARP.Trace.WARPState, snapWARP.Trace)
	}
	t.Logf("Verified live WARP tunnel! endpoint=%s colo=%s warp=%s latency=%dms",
		snapWARP.WARPEndpoint, snapWARP.Trace.Colo, snapWARP.Trace.WARPState, snapWARP.Trace.LatencyMs)
}
