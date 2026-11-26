package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/shivam098/one-dot/core-go/doh"
	"github.com/shivam098/one-dot/core-go/engine"
	"github.com/shivam098/one-dot/core-go/proxy"
)

func main() {
	if len(os.Args) < 2 {
		runServe(os.Args[1:])
		return
	}
	switch os.Args[1] {
	case "serve":
		runServe(os.Args[2:])
	case "up":
		runUp(os.Args[2:])
	case "export-wg":
		runExportWG(os.Args[2:])
	case "export-mobileconfig":
		runExportMobileConfig(os.Args[2:])
	default:
		runServe(os.Args[1:])
	}
}

func runServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:19411", "Local loopback control API address")
	configDir := fs.String("config-dir", "", "Configuration directory")
	_ = fs.Parse(args)

	if !strings.HasPrefix(*listen, "127.0.0.1:") && !strings.HasPrefix(*listen, "localhost:") {
		log.Fatalf("refusing to bind control server to non-loopback address %q", *listen)
	}

	mgr := engine.NewManager(*configDir)
	mux := http.NewServeMux()

	mux.HandleFunc("/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		refresh := r.URL.Query().Get("trace") == "1"
		writeJSON(w, http.StatusOK, mgr.Status(refresh))
	})

	mux.HandleFunc("/v1/connect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		var cfg engine.ConnectConfig
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&cfg)
		}
		ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
		defer cancel()
		snap, err := mgr.Connect(ctx, cfg)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, snap)
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("/v1/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		writeJSON(w, http.StatusOK, mgr.Disconnect())
	})

	mux.HandleFunc("/v1/trace", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		info, err := mgr.RefreshTrace(ctx)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, info)
	})

	mux.HandleFunc("/v1/export/wireguard", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		conf, err := mgr.ExportWireGuardConf(ctx)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(conf))
	})

	mux.HandleFunc("/v1/export/mobileconfig", func(w http.ResponseWriter, r *http.Request) {
		fam := doh.FamilyMode(r.URL.Query().Get("family"))
		if fam == "" {
			fam = doh.FamilyOff
		}
		xml := engine.RenderAppleMobileConfig(fam)
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		_, _ = w.Write([]byte(xml))
	})

	srv := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		mgr.Disconnect()
		_ = srv.Close()
	}()

	log.Printf("onedot-engine control server listening on http://%s", *listen)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("listen failed: %v", err)
	}
}

func runUp(args []string) {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	mode := fs.String("mode", "warp", "Mode: warp | dpi | doh")
	family := fs.String("family", "off", "Family DNS mode: off | malware | family")
	sysProxy := fs.Bool("system-proxy", false, "Configure macOS system proxy while running")
	proxyPort := fs.Int("proxy-port", 19412, "Local HTTP/SOCKS5 proxy port")
	dnsPort := fs.Int("dns-port", 19453, "Local UDP DNS port")
	configDir := fs.String("config-dir", "", "Configuration directory")
	_ = fs.Parse(args)

	mgr := engine.NewManager(*configDir)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	snap, err := mgr.Connect(ctx, engine.ConnectConfig{
		Mode:        proxy.Mode(*mode),
		Family:      doh.FamilyMode(*family),
		SystemProxy: *sysProxy,
		ProxyPort:   *proxyPort,
		DNSPort:     *dnsPort,
	})
	cancel()
	if err != nil {
		log.Fatalf("connect failed: %v", err)
	}

	enc, _ := json.MarshalIndent(snap, "", "  ")
	fmt.Println(string(enc))

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	mgr.Disconnect()
}

func runExportWG(args []string) {
	fs := flag.NewFlagSet("export-wg", flag.ExitOnError)
	configDir := fs.String("config-dir", "", "Configuration directory")
	_ = fs.Parse(args)

	mgr := engine.NewManager(*configDir)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conf, err := mgr.ExportWireGuardConf(ctx)
	if err != nil {
		log.Fatalf("export-wg failed: %v", err)
	}
	fmt.Print(conf)
}

func runExportMobileConfig(args []string) {
	fs := flag.NewFlagSet("export-mobileconfig", flag.ExitOnError)
	family := fs.String("family", "off", "Family DNS mode: off | malware | family")
	_ = fs.Parse(args)
	fmt.Print(engine.RenderAppleMobileConfig(doh.FamilyMode(*family)))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
