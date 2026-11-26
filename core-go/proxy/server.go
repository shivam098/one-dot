package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/shivam098/one-dot/core-go/doh"
	"github.com/shivam098/one-dot/core-go/dpi"
	"github.com/shivam098/one-dot/core-go/warp"
)

// Mode defines how outbound connections from the local proxy are routed.
type Mode string

const (
	ModeWARP Mode = "warp" // Full encrypted Cloudflare WARP WireGuard tunnel
	ModeDPI  Mode = "dpi"  // IP-pinned 1.1.1.1 DoH + TLS ClientHello SNI fragmentation
	ModeDoH  Mode = "doh"  // IP-pinned 1.1.1.1 DoH + direct TCP connection
)

// Server serves HTTP, HTTPS CONNECT, and SOCKS5 on a single loopback port.
type Server struct {
	listener  net.Listener
	mode      Mode
	resolver  *doh.Resolver
	tunnel    *warp.Tunnel
	bytesUp   atomic.Int64
	bytesDown atomic.Int64
	active    atomic.Int64
}

func Start(listenAddr string, mode Mode, resolver *doh.Resolver, tunnel *warp.Tunnel) (*Server, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	s := &Server{
		listener: ln,
		mode:     mode,
		resolver: resolver,
		tunnel:   tunnel,
	}
	go s.acceptLoop()
	return s, nil
}

func (s *Server) Addr() string {
	return s.listener.Addr().String()
}

func (s *Server) Port() int {
	return s.listener.Addr().(*net.TCPAddr).Port
}

func (s *Server) Stats() (up int64, down int64, activeConns int64) {
	return s.bytesUp.Load(), s.bytesDown.Load(), s.active.Load()
}

func (s *Server) Close() error {
	return s.listener.Close()
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.active.Add(1)
		go func(c net.Conn) {
			defer func() {
				_ = c.Close()
				s.active.Add(-1)
			}()
			s.handleConn(c)
		}(conn)
	}
}

func (s *Server) handleConn(c net.Conn) {
	br := bufio.NewReaderSize(c, 16384)
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	firstByte, err := br.Peek(1)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil || len(firstByte) == 0 {
		return
	}
	if firstByte[0] == 0x05 {
		s.handleSOCKS5(c, br)
		return
	}
	s.handleHTTP(c, br)
}

func (s *Server) dialTarget(ctx context.Context, hostPort string) (net.Conn, bool, error) {
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil, false, err
	}

	if s.mode == ModeWARP && s.tunnel != nil {
		// Resolve inside tunnel or via DoH so ISP never sees DNS
		targetAddr := hostPort
		if net.ParseIP(host) == nil {
			if ips, err := s.resolver.LookupIP(ctx, host); err == nil && len(ips) > 0 {
				targetAddr = net.JoinHostPort(ips[0].String(), portStr)
			} else if addrs, err2 := s.tunnel.LookupContextHost(ctx, host); err2 == nil && len(addrs) > 0 {
				targetAddr = net.JoinHostPort(addrs[0], portStr)
			}
		}
		upConn, err := s.tunnel.DialContext(ctx, "tcp", targetAddr)
		return upConn, false, err
	}

	// ModeDPI or ModeDoH: resolve via IP-pinned Cloudflare 1.1.1.1 DoH
	ips, err := s.resolver.LookupIP(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, false, fmt.Errorf("DoH resolve %s: %w", host, err)
	}

	var lastErr error
	for _, ip := range ips {
		addr := net.JoinHostPort(ip.String(), portStr)
		var d net.Dialer
		upConn, dErr := d.DialContext(ctx, "tcp", addr)
		if dErr != nil {
			lastErr = dErr
			continue
		}
		if tcpC, ok := upConn.(*net.TCPConn); ok {
			_ = tcpC.SetNoDelay(true)
		}
		return upConn, s.mode == ModeDPI, nil
	}
	return nil, false, lastErr
}

func (s *Server) handleHTTP(c net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if strings.EqualFold(req.Method, http.MethodConnect) {
		target := req.Host
		if !strings.Contains(target, ":") {
			target += ":443"
		}
		upstream, fragmentFirst, err := s.dialTarget(ctx, target)
		if err != nil {
			_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer upstream.Close()

		if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}

		// Flush any buffered client bytes after CONNECT
		buffered := br.Buffered()
		var clientReader net.Conn = &bufferedConn{Conn: c, r: br}
		_ = buffered

		if fragmentFirst {
			up, down := dpi.PipeWithFirstPacketFragmentation(clientReader, upstream, 2*time.Millisecond)
			s.bytesUp.Add(up)
			s.bytesDown.Add(down)
		} else {
			up, down := pipeBidirectional(clientReader, upstream)
			s.bytesUp.Add(up)
			s.bytesDown.Add(down)
		}
		return
	}

	// Plain HTTP forward proxy request (e.g. GET http://example.com/)
	host := req.URL.Host
	if host == "" {
		host = req.Host
	}
	if !strings.Contains(host, ":") {
		host += ":80"
	}
	upstream, fragmentFirst, err := s.dialTarget(ctx, host)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer upstream.Close()

	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")

	var outBuf strings.Builder
	path := req.URL.RequestURI()
	if path == "" {
		path = "/"
	}
	fmt.Fprintf(&outBuf, "%s %s HTTP/1.1\r\nHost: %s\r\n", req.Method, path, req.Host)
	for k, vals := range req.Header {
		if strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vals {
			fmt.Fprintf(&outBuf, "%s: %s\r\n", k, v)
		}
	}
	outBuf.WriteString("\r\n")
	headerBytes := []byte(outBuf.String())

	if fragmentFirst {
		if err := dpi.WriteFragmented(upstream, headerBytes, 2*time.Millisecond); err != nil {
			return
		}
	} else {
		if _, err := upstream.Write(headerBytes); err != nil {
			return
		}
	}
	s.bytesUp.Add(int64(len(headerBytes)))

	if req.Body != nil {
		go func() {
			n, _ := io.Copy(upstream, req.Body)
			s.bytesUp.Add(n)
		}()
	}
	nDown, _ := io.Copy(c, upstream)
	s.bytesDown.Add(nDown)
}

func (s *Server) handleSOCKS5(c net.Conn, br *bufio.Reader) {
	// Greeting: VER, NMETHODS, METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Reply: no authentication required (0x05, 0x00)
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER, CMD, RSV, ATYP
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil || reqHdr[0] != 0x05 {
		return
	}
	if reqHdr[1] != 0x01 { // Only CONNECT supported
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch reqHdr[3] {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	case 0x03: // Domain
		lenByte, err := br.ReadByte()
		if err != nil {
			return
		}
		dom := make([]byte, int(lenByte))
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04: // IPv6
		ip := make([]byte, 16)
		if _, err := io.ReadFull(br, ip); err != nil {
			return
		}
		host = net.IP(ip).String()
	default:
		return
	}

	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(br, portBytes); err != nil {
		return
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(portBytes)))
	target := net.JoinHostPort(host, port)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	upstream, fragmentFirst, err := s.dialTarget(ctx, target)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	// Success reply
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}

	clientConn := &bufferedConn{Conn: c, r: br}
	if fragmentFirst {
		up, down := dpi.PipeWithFirstPacketFragmentation(clientConn, upstream, 2*time.Millisecond)
		s.bytesUp.Add(up)
		s.bytesDown.Add(down)
	} else {
		up, down := pipeBidirectional(clientConn, upstream)
		s.bytesUp.Add(up)
		s.bytesDown.Add(down)
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (bc *bufferedConn) Read(b []byte) (int, error) {
	return bc.r.Read(b)
}

func pipeBidirectional(a, b net.Conn) (up int64, down int64) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		up, _ = io.Copy(b, a)
		if tc, ok := b.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		} else {
			// netstack gonet.TCPConn also implements CloseWrite
			if cw, ok := b.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
		}
	}()
	down, _ = io.Copy(a, b)
	if tc, ok := a.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	<-done
	_ = errors.New
	return up, down
}
