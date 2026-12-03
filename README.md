# OneDot (`1.1.1.1` + WARP + DPI Bypass)

An open-source, cross-platform **1-Switch faster & unrestricted Internet client** for **macOS**, **iOS**, and **Android** — inspired by Cloudflare's `1.1.1.1: Faster Internet`, combined with native **TLS SNI / DPI packet fragmentation** to defeat ISP website restrictions at line speed.

---

## Why Websites Get Blocked by ISPs — and How OneDot Bypasses All 3 Layers

Network providers typically enforce website restrictions using one or more of three techniques:

| ISP Restriction Layer | How ISPs Block You | OneDot Engine That Defeats It |
| :--- | :--- | :--- |
| **1. DNS Poisoning / Hijacking** | Intercepting UDP port `53` queries and returning fake IPs or `NXDOMAIN` | **1.1.1.1 Encrypted DoH** (IP-pinned HTTPS directly to `1.1.1.1` / `1.0.0.1`, bypassing system DNS) |
| **2. Deep Packet Inspection (TLS SNI & HTTP `Host`)** | Inspecting the unencrypted `server_name` extension inside the first TLS `ClientHello` TCP packet and injecting TCP `RST` | **Fast Local DPI Fragmentation + 1.1.1.1 DoH** (`TCP_NODELAY` multi-segment splitting right across the SNI hostname — **zero VPN speed penalty**) |
| **3. Direct IP / ASN Blackholing** | Dropping packets routed to target server IP ranges | **Cloudflare WARP Full WireGuard Tunnel** (Curve25519 registration + userspace WireGuard tunnel exiting via Cloudflare's global Anycast network with `warp=on`) |

Also includes **1.1.1.1 for Families** modes out of the box:
- `1.1.1.1` — Standard unfiltered encrypted DNS
- `1.1.1.2` — Malware protection (`security.cloudflare-dns.com`)
- `1.1.1.3` — Malware & Adult content protection (`family.cloudflare-dns.com`)

---

## Repository Layout

```text
.
├── core-go/                 # Go userspace engine (WireGuard netstack + SNI splitter + DoH + macOS system proxy)
│   ├── cmd/onedot-engine/   # CLI & loopback daemon (127.0.0.1:19411)
│   ├── dpi/                 # TLS ClientHello SNI parser & TCP_NODELAY packet splitter
│   ├── doh/                 # IP-pinned RFC 8484 & JSON DoH resolver + local UDP DNS server
│   ├── warp/                # Cloudflare WARP v0a4471 registration & userspace wireguard-go tunnel
│   ├── proxy/               # Unified HTTP / HTTPS CONNECT / SOCKS5 proxy
│   └── sysproxy/            # Crash-safe macOS networksetup active-service proxy manager
├── apple/                   # Shared Swift 6 package + XcodeGen project for macOS & iOS
│   ├── Sources/OneDotCore/  # Shared models, SwiftUI 1-Switch components, SNI splitter, DoH/WARP client
│   ├── Sources/OneDotMac/   # Native macOS Menu Bar + Window app
│   ├── Sources/OneDotIOS/   # Native iOS app, built as OneDotIOS (1-Switch VPN, paid team) and OneDotIOSFree (free team)
│   └── Sources/OneDotPacketTunnel/ # iOS NEPacketTunnelProvider extension (OneDotIOS only)
├── android/                 # Native Kotlin + Jetpack Compose Android app
│   └── app/src/main/java/io/github/shivam098/onedot/
│       ├── MainActivity.kt  # Compose 1-Switch UI + live Cloudflare trace telemetry
│       ├── net/             # IP-pinned DoH, WARP registrar, TLS SNI splitter, IPv4/UDP DNS codec
│       └── vpn/             # Android VpnService (GoBackend WireGuard + TUN DoH + protected DPI proxy + QS Tile)
├── docs/
│   └── ios.md               # Running OneDot on an iPhone with a free or paid Apple team
└── scripts/
    └── package-macos.sh     # Builds, embeds helper daemon, codesigns, and installs OneDot.app
```

---

## Quick Start

### 1. macOS (`OneDot.app` — Menu Bar + Window)

Build and install directly to `/Applications/OneDot.app` (requires Go 1.24+ and Xcode 16+):

```bash
./scripts/package-macos.sh --install
open -a /Applications/OneDot.app
```

Or download `OneDot-macOS-arm64.zip` from **Releases**, unzip `OneDot.app` to `/Applications`, and click the giant **1-Switch** in the window or macOS Menu Bar.

#### Headless CLI Usage (`onedot-engine`)
```bash
cd core-go
go build -o bin/onedot-engine ./cmd/onedot-engine

# Start full Cloudflare WARP tunnel + configure macOS system proxy
./bin/onedot-engine up --mode warp --system-proxy

# Or ultra-fast local DPI/SNI fragmentation + 1.1.1.1 DoH
./bin/onedot-engine up --mode dpi --system-proxy

# Export standard WireGuard config or Apple Encrypted DNS profile
./bin/onedot-engine export-wg > OneDot-WARP.conf
./bin/onedot-engine export-mobileconfig --family off > OneDot-1.1.1.1.mobileconfig
```

---

### 2. Android (`OneDot-Android.apk`)

Install the prebuilt APK from **Releases** (`adb install OneDot-Android.apk`) or build from source with JDK 17 and Android SDK 35:

```bash
cd android
./gradlew testDebugUnitTest assembleDebug
adb install app/build/outputs/apk/debug/app-debug.apk
```

Includes:
- **1.1.1.1 with WARP** via embedded `libwg-go.so` (`com.wireguard.android:tunnel`)
- **Fast DPI Bypass + 1.1.1.1 DoH** via Android `VpnService` TUN DNS interceptor + `protect()`ed local SNI-fragmenting proxy
- **Quick Settings Tile** (`1.1.1.1 OneDot`) for 1-tap toggling from the Android notification shade

---

### 3. iOS (`OneDotIOS` and `OneDotIOSFree`)

The iPhone app comes in two builds of the same code. [docs/ios.md](docs/ios.md) has step-by-step setup for both.

| Scheme | Bundle ID | Signing | What you get |
|---|---|---|---|
| `OneDotIOSFree` | `io.github.shivam098.onedot.ios.free` | Free Apple ID (Personal Team) | **1.1.1.1 with WARP** as a `.conf` for the free [WireGuard app](https://apps.apple.com/us/app/wireguard/id1441195209), and a system-wide **1.1.1.1 Encrypted DNS** `.mobileconfig` profile |
| `OneDotIOS` | `io.github.shivam098.onedot.ios` (+ `.tunnel` extension) | Paid [Apple Developer Program](https://developer.apple.com/programs/) membership | The in-app 1-Switch VPN (packet tunnel + encrypted DNS settings), plus both options above |

1. Open `apple/OneDot.xcodeproj` in Xcode. It's generated from `apple/project.yml`; after editing that file, run `cd apple && xcodegen generate`.
2. **No paid Apple Developer account?** Select the **`OneDotIOSFree`** scheme, set your Personal Team under *Signing & Capabilities*, and run it on your iPhone. Apple doesn't give free teams the Network Extension capability, so this build leaves out the in-app VPN switch. It leads with **Create WARP config** → **Share to WireGuard…** and **Create DNS profile** → **Save profile…** instead. Free-team installs stop opening after 7 days; run from Xcode again to renew.
3. **With a paid membership**, select the **`OneDotIOS`** scheme and set your team on both the `OneDotIOS` and `OneDotPacketTunnel` targets. The in-app VPN switch needs this build.

Network Extensions don't run in the iOS Simulator, so there both builds show only the WireGuard and DNS profile options.

---

## Running Tests

```bash
# Go engine tests
cd core-go && go test -v ./...

# Swift shared core tests
cd apple && swift test

# Android unit tests
cd android && ./gradlew testDebugUnitTest
```

---

## Disclaimer & Attribution

OneDot is an independent open-source project licensed under the [MIT License](LICENSE) and is not affiliated with or endorsed by Cloudflare, Inc. `1.1.1.1` and `WARP` are services operated by Cloudflare, Inc. Usage of Cloudflare's network is subject to Cloudflare's Terms of Service.
