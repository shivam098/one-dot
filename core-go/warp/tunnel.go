package warp

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Tunnel runs a userspace Cloudflare WARP WireGuard interface + gVisor TCP/UDP netstack.
type Tunnel struct {
	dev      *device.Device
	tnet     *netstack.Net
	endpoint string
}

// StartTunnel brings up a userspace WireGuard tunnel to Cloudflare WARP, automatically testing
// candidate UDP ports (2408, 500, 4500, 1701) if the primary port is blocked by the ISP.
func StartTunnel(ctx context.Context, acc *Account, dnsAddr string) (*Tunnel, error) {
	privHex, err := KeyToHex(acc.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	peerHex, err := KeyToHex(acc.PeerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("peer public key: %w", err)
	}

	var localAddrs []netip.Addr
	v4, err := netip.ParseAddr(strings.Split(acc.AddressV4, "/")[0])
	if err != nil {
		return nil, fmt.Errorf("parse WARP v4 %q: %w", acc.AddressV4, err)
	}
	localAddrs = append(localAddrs, v4)
	if acc.AddressV6 != "" {
		if v6, err6 := netip.ParseAddr(strings.Split(acc.AddressV6, "/")[0]); err6 == nil {
			localAddrs = append(localAddrs, v6)
		}
	}

	dnsIP, err := netip.ParseAddr(dnsAddr)
	if err != nil {
		dnsIP = netip.MustParseAddr("1.1.1.1")
	}

	candidates := buildEndpointCandidates(acc)
	var lastErr error

	for _, ep := range candidates {
		tun, tnet, err := netstack.CreateNetTUN(localAddrs, []netip.Addr{dnsIP}, 1280)
		if err != nil {
			return nil, fmt.Errorf("create netstack tun: %w", err)
		}
		logger := device.NewLogger(device.LogLevelSilent, "")
		dev := device.NewDevice(tun, conn.NewDefaultBind(), logger)

		ipc := fmt.Sprintf(
			"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=25\n",
			privHex, peerHex, ep,
		)
		if err := dev.IpcSet(ipc); err != nil {
			dev.Close()
			lastErr = err
			continue
		}
		if err := dev.Up(); err != nil {
			dev.Close()
			lastErr = err
			continue
		}

		// Verify live handshake by dialing 1.1.1.1:443 inside the WireGuard tunnel
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		c, dialErr := tnet.DialContext(probeCtx, "tcp4", "1.1.1.1:443")
		cancel()
		if dialErr == nil {
			_ = c.Close()
			return &Tunnel{dev: dev, tnet: tnet, endpoint: ep}, nil
		}

		dev.Close()
		lastErr = fmt.Errorf("handshake probe via %s failed: %w", ep, dialErr)
	}

	return nil, fmt.Errorf("unable to establish WARP WireGuard tunnel across endpoints %v: %w", candidates, lastErr)
}

func buildEndpointCandidates(acc *Account) []string {
	hosts := []string{}
	if acc.EndpointIPv4 != "" {
		hosts = append(hosts, acc.EndpointIPv4)
	}
	hosts = append(hosts, "162.159.192.1", "162.159.193.1")

	ports := acc.CandidatePorts
	if len(ports) == 0 {
		ports = []int{2408, 500, 4500, 1701}
	}

	seen := map[string]bool{}
	var out []string
	for _, h := range hosts {
		for _, p := range ports {
			if p <= 0 {
				continue
			}
			ep := fmt.Sprintf("%s:%d", h, p)
			if !seen[ep] {
				seen[ep] = true
				out = append(out, ep)
			}
		}
	}
	return out
}

func (t *Tunnel) Endpoint() string {
	return t.endpoint
}

func (t *Tunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return t.tnet.DialContext(ctx, network, address)
}

func (t *Tunnel) LookupContextHost(ctx context.Context, host string) ([]string, error) {
	return t.tnet.LookupContextHost(ctx, host)
}

func (t *Tunnel) Close() {
	if t.dev != nil {
		t.dev.Close()
	}
}
