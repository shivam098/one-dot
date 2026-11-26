package doh

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/shivam098/one-dot/core-go/dpi"
	"golang.org/x/net/dns/dnsmessage"
)

// FamilyMode selects which Cloudflare 1.1.1.1 resolver profile to use.
type FamilyMode string

const (
	FamilyOff     FamilyMode = "off"     // 1.1.1.1 — Standard privacy DNS
	FamilyMalware FamilyMode = "malware" // 1.1.1.2 — Malware blocking
	FamilyAdult   FamilyMode = "family"  // 1.1.1.3 — Malware + Adult content blocking
)

// Profile holds IP-pinned Cloudflare DoH configuration so resolution never depends on ISP DNS.
type Profile struct {
	Mode       FamilyMode
	Endpoint   string
	ServerName string
	Bootstrap  []string
}

func GetProfile(mode FamilyMode) Profile {
	switch mode {
	case FamilyMalware:
		return Profile{
			Mode:       FamilyMalware,
			Endpoint:   "https://security.cloudflare-dns.com/dns-query",
			ServerName: "security.cloudflare-dns.com",
			Bootstrap:  []string{"1.1.1.2:443", "1.0.0.2:443"},
		}
	case FamilyAdult:
		return Profile{
			Mode:       FamilyAdult,
			Endpoint:   "https://family.cloudflare-dns.com/dns-query",
			ServerName: "family.cloudflare-dns.com",
			Bootstrap:  []string{"1.1.1.3:443", "1.0.0.3:443"},
		}
	default:
		return Profile{
			Mode:       FamilyOff,
			Endpoint:   "https://cloudflare-dns.com/dns-query",
			ServerName: "cloudflare-dns.com",
			Bootstrap:  []string{"1.1.1.1:443", "1.0.0.1:443"},
		}
	}
}

type cacheEntry struct {
	ips     []net.IP
	expires time.Time
}

// Resolver resolves DNS via IP-pinned Cloudflare DNS-over-HTTPS (RFC 8484 + JSON API) with TTL caching.
type Resolver struct {
	mu      sync.RWMutex
	profile Profile
	client  *http.Client
	cache   map[string]cacheEntry
}

func NewResolver(mode FamilyMode) *Resolver {
	r := &Resolver{
		cache: make(map[string]cacheEntry),
	}
	r.SetFamilyMode(mode)
	return r
}

func (r *Resolver) SetFamilyMode(mode FamilyMode) {
	prof := GetProfile(mode)
	transport := &http.Transport{
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        16,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 8 * time.Second,
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var lastErr error
			for _, ipPort := range prof.Bootstrap {
				rawConn, err := dpi.DialFragmented(ctx, ipPort, 2*time.Millisecond)
				if err != nil {
					lastErr = err
					continue
				}
				tlsConn := tls.Client(rawConn, &tls.Config{
					ServerName: prof.ServerName,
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
			return nil, fmt.Errorf("doh bootstrap dial failed: %w", lastErr)
		},
	}

	r.mu.Lock()
	r.profile = prof
	r.client = &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
	}
	r.cache = make(map[string]cacheEntry)
	r.mu.Unlock()
}

func (r *Resolver) CurrentProfile() Profile {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.profile
}

type dnsJSONResp struct {
	Status int `json:"Status"`
	Answer []struct {
		Name string `json:"name"`
		Type int    `json:"type"`
		TTL  int    `json:"TTL"`
		Data string `json:"data"`
	} `json:"Answer"`
}

// LookupIP resolves IPv4 (and fallback IPv6) addresses for host using Cloudflare DoH without touching ISP DNS.
func (r *Resolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if strings.EqualFold(host, "localhost") {
		return []net.IP{net.IPv4(127, 0, 0, 1)}, nil
	}

	r.mu.RLock()
	if ent, ok := r.cache[strings.ToLower(host)]; ok && time.Now().Before(ent.expires) {
		ips := append([]net.IP(nil), ent.ips...)
		r.mu.RUnlock()
		return ips, nil
	}
	client := r.client
	prof := r.profile
	r.mu.RUnlock()

	ips, minTTL, err := queryJSONType(ctx, client, prof.Endpoint, host, "A")
	if err != nil || len(ips) == 0 {
		v6, ttl6, err6 := queryJSONType(ctx, client, prof.Endpoint, host, "AAAA")
		if err == nil && len(v6) > 0 {
			ips = append(ips, v6...)
			minTTL = ttl6
		} else if err != nil && err6 != nil {
			return nil, err
		} else if len(v6) > 0 {
			ips = v6
			minTTL = ttl6
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("doh: no records found for %s", host)
	}
	if minTTL < 30 {
		minTTL = 30
	}
	if minTTL > 600 {
		minTTL = 600
	}

	r.mu.Lock()
	r.cache[strings.ToLower(host)] = cacheEntry{
		ips:     ips,
		expires: time.Now().Add(time.Duration(minTTL) * time.Second),
	}
	r.mu.Unlock()
	return ips, nil
}

func queryJSONType(ctx context.Context, client *http.Client, endpoint, host, qtype string) ([]net.IP, int, error) {
	u := fmt.Sprintf("%s?name=%s&type=%s", endpoint, url.QueryEscape(host), url.QueryEscape(qtype))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/dns-json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("doh HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, 0, err
	}
	var parsed dnsJSONResp
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, 0, err
	}
	var ips []net.IP
	minTTL := 300
	for _, ans := range parsed.Answer {
		if ans.Type == 1 || ans.Type == 28 {
			if ip := net.ParseIP(strings.TrimSpace(ans.Data)); ip != nil {
				ips = append(ips, ip)
				if ans.TTL > 0 && ans.TTL < minTTL {
					minTTL = ans.TTL
				}
			}
		}
	}
	return ips, minTTL, nil
}

// ExchangeWire sends a raw RFC 8484 DNS wireformat query over HTTPS and returns the raw DNS response packet.
func (r *Resolver) ExchangeWire(ctx context.Context, wireQuery []byte) ([]byte, error) {
	if len(wireQuery) < 12 {
		return nil, errors.New("dns packet too short")
	}
	r.mu.RLock()
	client := r.client
	prof := r.profile
	r.mu.RUnlock()

	// Normalize DNS ID to 0 per RFC 8484 caching recommendation, then restore caller ID
	origID := [2]byte{wireQuery[0], wireQuery[1]}
	payload := append([]byte(nil), wireQuery...)
	payload[0], payload[1] = 0, 0

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, prof.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh wire HTTP %d", resp.StatusCode)
	}
	ans, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}
	if len(ans) < 12 {
		return nil, errors.New("doh wire response too short")
	}
	ans[0], ans[1] = origID[0], origID[1]
	return ans, nil
}

// BuildWireQuery constructs a standard DNS A query packet (used for self-tests and UDP DNS forwarding).
func BuildWireQuery(domain string) ([]byte, error) {
	if !strings.HasSuffix(domain, ".") {
		domain += "."
	}
	name, err := dnsmessage.NewName(domain)
	if err != nil {
		return nil, err
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x1111, RecursionDesired: true},
		Questions: []dnsmessage.Question{
			{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
		},
	}
	return msg.Pack()
}

// UDPServer listens on a local UDP address (e.g. 127.0.0.1:5354) and answers DNS queries via RFC 8484 DoH.
type UDPServer struct {
	conn     *net.UDPConn
	resolver *Resolver
	wg       sync.WaitGroup
}

func StartUDPServer(listenAddr string, resolver *Resolver) (*UDPServer, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	s := &UDPServer{conn: conn, resolver: resolver}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

func (s *UDPServer) Addr() string {
	return s.conn.LocalAddr().String()
}

func (s *UDPServer) serve() {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, clientAddr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		go func(q []byte, addr *net.UDPAddr) {
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			resp, err := s.resolver.ExchangeWire(ctx, q)
			if err == nil && len(resp) > 0 {
				_, _ = s.conn.WriteToUDP(resp, addr)
			}
		}(pkt, clientAddr)
	}
}

func (s *UDPServer) Close() error {
	err := s.conn.Close()
	s.wg.Wait()
	return err
}
