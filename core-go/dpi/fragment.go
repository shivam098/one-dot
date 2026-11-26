package dpi

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"time"
)

// SNISpan describes the byte range [Start, End) of the SNI server_name inside a TLS ClientHello record.
type SNISpan struct {
	Start int
	End   int
	Name  string
}

// FindClientHelloSNI parses a single TLS record containing a Handshake ClientHello and returns
// the byte offsets of the SNI hostname within buf, if present.
func FindClientHelloSNI(buf []byte) (SNISpan, bool) {
	// Minimum TLS record header (5) + Handshake header (4) + Version (2) + Random (32) + SessionID len (1)
	if len(buf) < 44 {
		return SNISpan{}, false
	}
	// ContentType 0x16 = Handshake, TLS major version 0x03
	if buf[0] != 0x16 || buf[1] != 0x03 {
		return SNISpan{}, false
	}
	recordLen := int(binary.BigEndian.Uint16(buf[3:5]))
	end := 5 + recordLen
	if end > len(buf) {
		end = len(buf)
	}
	pos := 5
	// HandshakeType 0x01 = ClientHello
	if pos+4 > end || buf[pos] != 0x01 {
		return SNISpan{}, false
	}
	hsLen := int(buf[pos+1])<<16 | int(buf[pos+2])<<8 | int(buf[pos+3])
	pos += 4
	hsEnd := pos + hsLen
	if hsEnd > end {
		hsEnd = end
	}

	// Skip client_version (2) + random (32)
	pos += 34
	if pos+1 > hsEnd {
		return SNISpan{}, false
	}
	// Session ID
	sidLen := int(buf[pos])
	pos += 1 + sidLen
	if pos+2 > hsEnd {
		return SNISpan{}, false
	}
	// Cipher Suites
	csLen := int(binary.BigEndian.Uint16(buf[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > hsEnd {
		return SNISpan{}, false
	}
	// Compression Methods
	compLen := int(buf[pos])
	pos += 1 + compLen
	if pos+2 > hsEnd {
		return SNISpan{}, false
	}
	// Extensions
	extTotalLen := int(binary.BigEndian.Uint16(buf[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > hsEnd {
		extEnd = hsEnd
	}

	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(buf[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(buf[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 5 { // server_name extension
			listLen := int(binary.BigEndian.Uint16(buf[pos : pos+2]))
			p := pos + 2
			listEnd := p + listLen
			if listEnd > pos+extLen {
				listEnd = pos + extLen
			}
			for p+3 <= listEnd {
				nameType := buf[p]
				nameLen := int(binary.BigEndian.Uint16(buf[p+1 : p+3]))
				p += 3
				if p+nameLen > listEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					return SNISpan{
						Start: p,
						End:   p + nameLen,
						Name:  string(buf[p : p+nameLen]),
					}, true
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return SNISpan{}, false
}

// ComputeSplitOffsets computes fragment cut points for an initial outbound packet so stateless/lightweight
// ISP DPI middleboxes cannot match plaintext TLS SNI or HTTP Host headers in a single TCP segment.
func ComputeSplitOffsets(payload []byte) []int {
	if len(payload) <= 2 {
		return nil
	}
	// TLS Handshake ClientHello
	if span, ok := FindClientHelloSNI(payload); ok {
		mid := span.Start + (span.End-span.Start)/2
		var cuts []int
		// Cut 1: right after first 2 bytes of TLS record header
		if span.Start > 2 {
			cuts = append(cuts, 2)
		}
		// Cut 2: right at SNI start
		if span.Start > 2 && span.Start < len(payload) {
			cuts = append(cuts, span.Start)
		}
		// Cut 3: middle of SNI hostname
		if mid > span.Start && mid < len(payload) {
			cuts = append(cuts, mid)
		}
		return cuts
	}

	// Plain HTTP request: split right inside "Host:" header if present
	if isHTTPRequest(payload) {
		idx := bytes.Index(bytes.ToLower(payload), []byte("\r\nhost:"))
		if idx >= 0 && idx+5 < len(payload) {
			// Split between "\r\nHo" and "st:"
			return []int{idx + 4}
		}
	}

	// Fallback if TLS record without detected SNI
	if payload[0] == 0x16 && len(payload) > 5 {
		return []int{1, 5}
	}
	return nil
}

func isHTTPRequest(b []byte) bool {
	prefixes := [][]byte{
		[]byte("GET "), []byte("POST "), []byte("HEAD "),
		[]byte("PUT "), []byte("DELETE "), []byte("OPTIONS "), []byte("PATCH "),
	}
	for _, p := range prefixes {
		if bytes.HasPrefix(b, p) {
			return true
		}
	}
	return false
}

// WriteFragmented writes payload across multiple flushed TCP segments using TCP_NODELAY.
func WriteFragmented(conn net.Conn, payload []byte, interChunkDelay time.Duration) error {
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
	}
	cuts := ComputeSplitOffsets(payload)
	if len(cuts) == 0 {
		_, err := conn.Write(payload)
		return err
	}

	prev := 0
	for _, cut := range cuts {
		if cut <= prev || cut >= len(payload) {
			continue
		}
		if _, err := conn.Write(payload[prev:cut]); err != nil {
			return err
		}
		if interChunkDelay > 0 {
			time.Sleep(interChunkDelay)
		}
		prev = cut
	}
	if prev < len(payload) {
		if _, err := conn.Write(payload[prev:]); err != nil {
			return err
		}
	}
	return nil
}

// FragmentingConn wraps a net.Conn and fragments only the very first Write (e.g. TLS ClientHello).
type FragmentingConn struct {
	net.Conn
	firstWriteDone bool
	Delay          time.Duration
}

func (fc *FragmentingConn) Write(b []byte) (int, error) {
	if !fc.firstWriteDone {
		fc.firstWriteDone = true
		if err := WriteFragmented(fc.Conn, b, fc.Delay); err != nil {
			return 0, err
		}
		return len(b), nil
	}
	return fc.Conn.Write(b)
}

// DialFragmented dials address over TCP and wraps the connection so its initial TLS/HTTP write is DPI-fragmented.
func DialFragmented(ctx context.Context, addr string, delay time.Duration) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
	}
	return &FragmentingConn{Conn: conn, Delay: delay}, nil
}

// PipeWithFirstPacketFragmentation copies client -> upstream (fragmenting the first client packet)
// and upstream -> client full-duplex until EOF.
func PipeWithFirstPacketFragmentation(client, upstream net.Conn, delay time.Duration) (upBytes int64, downBytes int64) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Read initial client packet (up to 16KB TLS record)
		firstBuf := make([]byte, 16384)
		_ = client.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, err := client.Read(firstBuf)
		_ = client.SetReadDeadline(time.Time{})
		if n > 0 {
			if wErr := WriteFragmented(upstream, firstBuf[:n], delay); wErr != nil {
				_ = upstream.Close()
				return
			}
			upBytes += int64(n)
		}
		if err != nil {
			if tcpUp, ok := upstream.(*net.TCPConn); ok {
				_ = tcpUp.CloseWrite()
			}
			return
		}
		copied, _ := io.Copy(upstream, client)
		upBytes += copied
		if tcpUp, ok := upstream.(*net.TCPConn); ok {
			_ = tcpUp.CloseWrite()
		}
	}()

	downBytes, _ = io.Copy(client, upstream)
	if tcpClient, ok := client.(*net.TCPConn); ok {
		_ = tcpClient.CloseWrite()
	}
	<-done
	return upBytes, downBytes
}
