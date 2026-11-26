package doh

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestResolverLookupAndWireUDP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	r := NewResolver(FamilyOff)
	ips, err := r.LookupIP(ctx, "example.com")
	if err != nil {
		t.Fatalf("LookupIP failed: %v", err)
	}
	if len(ips) == 0 {
		t.Fatalf("expected at least 1 IP for example.com")
	}

	udpSrv, err := StartUDPServer("127.0.0.1:0", r)
	if err != nil {
		t.Fatalf("StartUDPServer: %v", err)
	}
	defer udpSrv.Close()

	wireQ, err := BuildWireQuery("cloudflare.com")
	if err != nil {
		t.Fatal(err)
	}

	c, err := net.DialTimeout("udp", udpSrv.Addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(6 * time.Second))

	if _, err := c.Write(wireQ); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 2048)
	n, err := c.Read(resp)
	if err != nil {
		t.Fatalf("UDP DoH read failed: %v", err)
	}
	if n < 12 || resp[0] != wireQ[0] || resp[1] != wireQ[1] {
		t.Fatalf("invalid DNS wire response len=%d", n)
	}
}
