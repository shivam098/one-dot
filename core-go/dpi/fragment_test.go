package dpi

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"
)

func captureClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	done := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := c2.Read(buf)
		done <- buf[:n]
		_ = c2.Close()
	}()

	tlsClient := tls.Client(c1, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
	})
	_ = tlsClient.SetDeadline(time.Now().Add(500 * time.Millisecond))
	_ = tlsClient.Handshake()

	hello := <-done
	if len(hello) == 0 {
		t.Fatalf("captured empty ClientHello")
	}
	return hello
}

func TestFindClientHelloSNIAndSplit(t *testing.T) {
	wantSNI := "blocked.example.org"
	hello := captureClientHello(t, wantSNI)

	span, ok := FindClientHelloSNI(hello)
	if !ok {
		t.Fatalf("expected SNI to be detected in real Go TLS ClientHello")
	}
	if span.Name != wantSNI {
		t.Fatalf("got SNI %q, want %q", span.Name, wantSNI)
	}

	cuts := ComputeSplitOffsets(hello)
	if len(cuts) < 3 {
		t.Fatalf("expected at least 3 split cuts for TLS ClientHello with SNI, got %v", cuts)
	}

	// Verify reassembled chunks equal original ClientHello byte-for-byte
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var received []byte
	var readCount int
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		for {
			n, rErr := conn.Read(buf)
			if n > 0 {
				readCount++
				received = append(received, buf[:n]...)
			}
			if rErr == io.EOF || rErr != nil {
				break
			}
		}
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFragmented(client, hello, 5*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	<-srvDone

	if !bytes.Equal(received, hello) {
		t.Fatalf("reassembled stream mismatch: got %d bytes, want %d bytes", len(received), len(hello))
	}
	if readCount < 2 {
		t.Fatalf("expected multiple TCP segments on loopback with delay, got readCount=%d", readCount)
	}
}

func TestHTTPSplitOffsets(t *testing.T) {
	req := []byte("GET / HTTP/1.1\r\nHost: restricted.example.com\r\nUser-Agent: test\r\n\r\n")
	cuts := ComputeSplitOffsets(req)
	if len(cuts) != 1 {
		t.Fatalf("expected 1 split inside Host header, got %v", cuts)
	}
	first := string(req[:cuts[0]])
	second := string(req[cuts[0]:])
	if bytes.Contains([]byte(first), []byte("Host:")) || bytes.Contains([]byte(second), []byte("Host:")) {
		t.Fatalf("expected Host: token to be split across segments, got %q | %q", first, second)
	}
}
