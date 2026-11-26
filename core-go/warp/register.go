package warp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shivam098/one-dot/core-go/dpi"
	"golang.org/x/crypto/curve25519"
)

const (
	warpAPIHost   = "api.cloudflareclient.com"
	warpRegPath   = "/v0a4471/reg"
	clientVersion = "a-6.35-4471"
	userAgent     = "WARP for Android"
)

var warpAPIPinnedIPs = []string{
	"104.16.24.84:443",
	"104.16.192.82:443",
}

// Account holds a registered Cloudflare WARP WireGuard profile persisted on disk.
type Account struct {
	DeviceID       string   `json:"device_id"`
	AccessToken    string   `json:"access_token"`
	LicenseKey     string   `json:"license_key,omitempty"`
	PrivateKey     string   `json:"private_key"`
	PublicKey      string   `json:"public_key"`
	AddressV4      string   `json:"address_v4"`
	AddressV6      string   `json:"address_v6"`
	PeerPublicKey  string   `json:"peer_public_key"`
	EndpointHost   string   `json:"endpoint_host"`
	EndpointIPv4   string   `json:"endpoint_ipv4"`
	CandidatePorts []int    `json:"candidate_ports"`
	CreatedAt      string   `json:"created_at"`
}

// GenerateKeypair generates a WireGuard Curve25519 private/public keypair encoded in standard base64.
func GenerateKeypair() (privateKeyB64, publicKeyB64 string, err error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	// Standard WireGuard clamping
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub), nil
}

// KeyToHex converts a base64 WireGuard key to 64-char lowercase hex for wireguard-go IPC.
func KeyToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("invalid key length %d", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

type regRequest struct {
	Key       string `json:"key"`
	InstallID string `json:"install_id"`
	FcmToken  string `json:"fcm_token"`
	Tos       string `json:"tos"`
	Model     string `json:"model"`
	Serial    string `json:"serial_number"`
	OsVersion string `json:"os_version"`
	KeyType   string `json:"key_type"`
	TunType   string `json:"tunnel_type"`
	Locale    string `json:"locale"`
}

type regResponse struct {
	ID      string `json:"id"`
	Token   string `json:"token"`
	Account struct {
		License string `json:"license"`
	} `json:"account"`
	Config struct {
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4    string `json:"v4"`
				V6    string `json:"v6"`
				Host  string `json:"host"`
				Ports []int  `json:"ports"`
			} `json:"endpoint"`
		} `json:"peers"`
	} `json:"config"`
}

func newResilientWARPClient() *http.Client {
	transport := &http.Transport{
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			candidates := append([]string{addr}, warpAPIPinnedIPs...)
			var lastErr error
			for _, target := range candidates {
				rawConn, err := dpi.DialFragmented(ctx, target, 2*time.Millisecond)
				if err != nil {
					lastErr = err
					continue
				}
				tlsConn := tls.Client(rawConn, &tls.Config{
					ServerName: warpAPIHost,
					NextProtos: []string{"h2", "http/1.1"},
					MinVersion: tls.VersionTLS12,
				})
				if err := tlsConn.HandshakeContext(ctx); err != nil {
					_ = rawConn.Close()
					lastErr = err
					continue
				}
				return tlsConn, nil
			}
			return nil, fmt.Errorf("warp api dial failed: %w", lastErr)
		},
	}
	return &http.Client{Transport: transport, Timeout: 15 * time.Second}
}

// Register enrolls a fresh free Cloudflare WARP WireGuard device.
func Register(ctx context.Context, modelName string) (*Account, error) {
	priv, pub, err := GenerateKeypair()
	if err != nil {
		return nil, err
	}
	var serialBytes [8]byte
	_, _ = rand.Read(serialBytes[:])
	if strings.TrimSpace(modelName) == "" {
		modelName = "OneDot"
	}

	payload, err := json.Marshal(regRequest{
		Key:       pub,
		InstallID: "",
		FcmToken:  "",
		Tos:       time.Now().UTC().Format("2006-01-02T15:04:05.000-07:00"),
		Model:     modelName,
		Serial:    hex.EncodeToString(serialBytes[:]),
		OsVersion: "",
		KeyType:   "curve25519",
		TunType:   "wireguard",
		Locale:    "en-US",
	})
	if err != nil {
		return nil, err
	}

	u := "https://" + warpAPIHost + warpRegPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("CF-Client-Version", clientVersion)
	req.Header.Set("User-Agent", userAgent)

	client := newResilientWARPClient()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("WARP register HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var parsed regResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("decode WARP response: %w", err)
	}
	if len(parsed.Config.Peers) == 0 {
		return nil, errors.New("WARP response contained no WireGuard peers")
	}

	peer := parsed.Config.Peers[0]
	v4Host := stripPort(peer.Endpoint.V4)
	if v4Host == "" {
		v4Host = "162.159.192.1"
	}
	ports := peer.Endpoint.Ports
	if len(ports) == 0 {
		ports = []int{2408, 500, 4500, 1701}
	}
	epHost := peer.Endpoint.Host
	if epHost == "" {
		epHost = fmt.Sprintf("%s:%d", v4Host, ports[0])
	}

	return &Account{
		DeviceID:       parsed.ID,
		AccessToken:    parsed.Token,
		LicenseKey:     parsed.Account.License,
		PrivateKey:     priv,
		PublicKey:      pub,
		AddressV4:      parsed.Config.Interface.Addresses.V4,
		AddressV6:      parsed.Config.Interface.Addresses.V6,
		PeerPublicKey:  peer.PublicKey,
		EndpointHost:   epHost,
		EndpointIPv4:   v4Host,
		CandidatePorts: ports,
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// LoadOrRegister loads an existing WARP account from path or registers and saves a new one.
func LoadOrRegister(ctx context.Context, path, modelName string) (*Account, error) {
	if data, err := os.ReadFile(path); err == nil {
		var acc Account
		if json.Unmarshal(data, &acc) == nil && acc.PrivateKey != "" && acc.PeerPublicKey != "" && acc.AddressV4 != "" {
			if len(acc.CandidatePorts) == 0 {
				acc.CandidatePorts = []int{2408, 500, 4500, 1701}
			}
			if acc.EndpointIPv4 == "" {
				acc.EndpointIPv4 = "162.159.192.1"
			}
			return &acc, nil
		}
	}

	acc, err := Register(ctx, modelName)
	if err != nil {
		return nil, err
	}
	if path != "" {
		_ = os.MkdirAll(filepath.Dir(path), 0o700)
		if encoded, mErr := json.MarshalIndent(acc, "", "  "); mErr == nil {
			_ = os.WriteFile(path, encoded, 0o600)
		}
	}
	return acc, nil
}

// ApplyLicenseKey binds an optional WARP+ license key to an existing registered account.
func ApplyLicenseKey(ctx context.Context, acc *Account, licenseKey, savePath string) error {
	licenseKey = strings.TrimSpace(licenseKey)
	if licenseKey == "" {
		return errors.New("license key cannot be empty")
	}
	body, _ := json.Marshal(map[string]string{"license": licenseKey})
	u := fmt.Sprintf("https://%s/v0a4471/reg/%s/account", warpAPIHost, acc.DeviceID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+acc.AccessToken)
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("CF-Client-Version", clientVersion)
	req.Header.Set("User-Agent", userAgent)

	resp, err := newResilientWARPClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return fmt.Errorf("WARP+ license update HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	acc.LicenseKey = licenseKey
	if savePath != "" {
		if encoded, mErr := json.MarshalIndent(acc, "", "  "); mErr == nil {
			_ = os.WriteFile(savePath, encoded, 0o600)
		}
	}
	return nil
}

// RenderWireGuardConf renders a standard WireGuard configuration file (.conf) usable in WireGuard apps.
func (a *Account) RenderWireGuardConf(dnsServer string) string {
	if dnsServer == "" {
		dnsServer = "1.1.1.1, 1.0.0.1"
	}
	port := 2408
	if len(a.CandidatePorts) > 0 && a.CandidatePorts[0] > 0 {
		port = a.CandidatePorts[0]
	}
	addrs := a.AddressV4 + "/32"
	if a.AddressV6 != "" {
		addrs += ", " + a.AddressV6 + "/128"
	}
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s
DNS = %s
MTU = 1280

[Peer]
PublicKey = %s
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = %s:%d
PersistentKeepalive = 25
`, a.PrivateKey, addrs, dnsServer, a.PeerPublicKey, a.EndpointIPv4, port)
}

func stripPort(hostPort string) string {
	hostPort = strings.TrimSpace(hostPort)
	if host, _, err := net.SplitHostPort(hostPort); err == nil {
		return host
	}
	return hostPort
}
