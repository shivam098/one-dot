# OneDot on iPhone

OneDot's iOS app comes in two builds made from the same code in `apple/Sources/OneDotIOS`:

| Xcode scheme | Bundle ID | Who can sign it | What it does |
|---|---|---|---|
| `OneDotIOSFree` ("OneDot Free") | `io.github.shivam098.onedot.ios.free` | Any Apple ID (free Personal Team) | Creates a **1.1.1.1 with WARP** config for the free WireGuard app and a **1.1.1.1 Encrypted DNS** profile, and checks your connection |
| `OneDotIOS` ("OneDot") | `io.github.shivam098.onedot.ios`, extension `io.github.shivam098.onedot.ios.tunnel` | A paid [Apple Developer Program](https://developer.apple.com/programs/) team | The one-tap VPN switch (packet tunnel and encrypted DNS settings), plus both options above |

The in-app VPN switch is built on Apple's Network Extension framework: a packet tunnel extension
(`OneDotPacketTunnel`) and `NEDNSSettingsManager`. Both need the Network Extension capability, and
Apple only gives that to paid Apple Developer Program teams. A free Personal Team can't sign
`OneDotIOS`, so `OneDotIOSFree` leaves the extension and its entitlements out.

At launch the app checks whether it can run the in-app tunnel: the packet tunnel extension has to be
embedded and it has to be running on a real device. If it can't, it hides the switch, says why, and
leads with the two options that work without it.

## Before you start

- A Mac with Xcode 16 or later (tested with Xcode 26.6 and the iOS 26.5 SDK).
- `apple/OneDot.xcodeproj` is generated from `apple/project.yml` with [XcodeGen](https://github.com/yonaskolb/XcodeGen)
  (`brew install xcodegen`). Edit `project.yml`, then run `cd apple && xcodegen generate`. Don't
  commit changes made in Xcode's target editor; the next regeneration overwrites them.
- On the iPhone, turn on **Developer Mode** (Settings → Privacy & Security → Developer Mode, then
  restart). The switch appears after the iPhone has been connected to Xcode once.

## Install OneDot Free with a free Apple ID

1. In Xcode, open **Settings → Accounts** and add your Apple ID. Xcode creates a
   *Your Name (Personal Team)* team for it.
2. Open `apple/OneDot.xcodeproj`, select the **OneDotIOSFree** target, open **Signing & Capabilities**
   and choose your Personal Team. Leave *Automatically manage signing* on.
3. Pick the **OneDotIOSFree** scheme and your iPhone as the run destination, then press **Run** (⌘R).
4. iOS blocks the first launch because it doesn't trust your developer certificate yet. On the iPhone
   open **Settings → General → VPN & Device Management**, tap your Apple ID under *Developer App* and
   tap **Trust**.

To build from Terminal instead, pass your team ID and let Xcode create the provisioning profile:

```bash
cd apple
xcodebuild -project OneDot.xcodeproj -scheme OneDotIOSFree -configuration Debug \
  -destination 'generic/platform=iOS' -derivedDataPath build \
  -allowProvisioningUpdates DEVELOPMENT_TEAM=<your team ID> build
xcrun devicectl list devices
xcrun devicectl device install app --device <device identifier> build/Build/Products/Debug-iphoneos/OneDotIOSFree.app
```

Your team ID is the `OU` field of your Apple Development certificate:
`security find-certificate -c "Apple Development" -p | openssl x509 -noout -subject`.

Apple sets these limits on a free Personal Team:

- The app stops opening after **7 days**. Run it from Xcode again to renew it. Installing over the
  existing app keeps its data, including your WARP registration.
- At most **3** apps signed by a free team can be installed on a device at once, and a free team can
  register at most **10** new App IDs per 7 days.
- No Network Extension, Personal VPN or other paid-only capabilities. That's why this build has no
  in-app VPN switch.

Regenerating the project with XcodeGen clears the team you picked in Xcode. Pick it again, or pass
`DEVELOPMENT_TEAM` on the command line.

## Use OneDot Free

The **1.1.1.1 for Families** menu at the top applies to both options. It picks the DNS servers:
1.1.1.1 (Standard), 1.1.1.2 (Block Malware) or 1.1.1.3 (Malware + Adult). After changing it, create
the config or profile again.

### 1.1.1.1 with WARP, through the WireGuard app

1. Install [WireGuard](https://apps.apple.com/app/wireguard/id1441195209) from the App Store. It's free.
2. In OneDot Free, tap **Create WARP config**. The first time, this registers a free WARP device with
   Cloudflare. The app saves the registration and reuses it until you delete the app.
3. Tap **Share to WireGuard…** and pick **WireGuard**. If WireGuard isn't in the list, tap
   **Save to Files**, then in WireGuard tap **+** → **Create from file or archive** and pick
   `OneDot-WARP.conf`.
4. Tap **Allow** when iOS asks to add a VPN configuration, then switch the tunnel on in WireGuard.
5. Back in OneDot Free, tap **Check again** under *Check your connection*: **WARP** should say **On**.
   You can also open [one.one.one.one/help](https://one.one.one.one/help).

The `.conf` file contains the private key of your WARP device. Treat it like a password and don't
post it anywhere.

### 1.1.1.1 Encrypted DNS profile

This encrypts every DNS lookup on the iPhone with DNS over HTTPS. It isn't a VPN, and the rest of your
traffic is unchanged.

1. In OneDot Free, tap **Create DNS profile**, then **Save profile…** → **Save to Files**.
2. Open the **Files** app and tap the saved `OneDot-DNS` file. iOS says *Profile Downloaded*. Tap
   **Close**.
3. Open **Settings** and tap **Profile Downloaded** near the top, or **General → VPN & Device
   Management**. Tap **Install** on each screen (iOS asks for your passcode on the way), then **Done**.
   The profile is marked *Not Signed* because it was made on your phone; that's expected. If you don't
   install a downloaded profile within about 8 minutes, iOS deletes it; tap the file in Files again.
4. Check it on [one.one.one.one/help](https://one.one.one.one/help): *Using DNS over HTTPS (DoH)*
   should say **Yes**. *Check your connection* in OneDot keeps showing **WARP Off**, because the
   profile only changes DNS.

To turn it off, remove the profile in **Settings → General → VPN & Device Management**. To switch to a
different 1.1.1.1 for Families option, remove the installed OneDot profile first, then install the
new one. If you have more than one DNS profile or DNS app, choose which one is used under
**Settings → General → VPN & Device Management → DNS**.

## Install the full OneDot build (paid Apple Developer Program)

1. In Xcode, choose your paid team on **both** the **OneDotIOS** and **OneDotPacketTunnel** targets
   (**Signing & Capabilities**). With automatic signing, Xcode registers both App IDs with the Network
   Extension capability. `apple/Resources/OneDotIOS.entitlements` asks for `packet-tunnel-provider`
   and `dns-settings`, and `apple/Resources/OneDotPacketTunnel.entitlements` asks for
   `packet-tunnel-provider`.
2. Pick the **OneDotIOS** scheme and your iPhone, then press **Run**.
3. In the app, pick a mode and tap the switch. Tap **Allow** when iOS asks to add VPN configurations.
   - **Fast DPI Bypass + 1.1.1.1** and **1.1.1.1 with WARP** start OneDot's packet tunnel (see the
     known limitations below).
   - **1.1.1.1 Encrypted DNS** saves encrypted DNS settings for OneDot. Turn them on in
     **Settings → General → VPN & Device Management → DNS**.
4. The WireGuard and DNS profile options are under **OTHER WAYS TO CONNECT**.

OneDot and OneDot Free have different bundle IDs, so they can be installed side by side.

## TestFlight (internal testing)

The full build can go to TestFlight for the internal testers on your team. It can't be released on
the App Store from an individual developer account: App Review guideline 5.4 requires VPN apps to
come from developers enrolled as an organization.

- The app and its tunnel extension are version 1.0, build 1. Before each new upload, raise
  `CFBundleVersion` for both `OneDotIOS` and `OneDotPacketTunnel` in `project.yml`; they must match.
- `ITSAppUsesNonExemptEncryption` is `NO`, so App Store Connect doesn't ask the encryption questions
  for each build. OneDot only uses encryption built into iOS: HTTPS through `URLSession`, DNS over
  HTTPS through `NEDNSOverHTTPSSettings` and `NEDNSSettingsManager`, and CryptoKit to create the WARP
  key pair. WireGuard itself runs in the separate WireGuard app. If OneDot ever bundles its own
  cryptography, such as WireGuard in the packet tunnel, set the key to `YES` and answer the export
  compliance questions again.
- Create the app in App Store Connect with the bundle ID `io.github.shivam098.onedot.ios` before
  the first upload.

Archive the **OneDotIOS** scheme (**Product → Archive**), then choose **Distribute App → TestFlight
Internal Only**. With automatic signing, Xcode creates App Store provisioning profiles with the
Network Extension capability for both the app and the tunnel. Archiving with automatic signing needs
a development profile, so the team needs at least one registered device.

## Simulator

Network Extensions don't run in the iOS Simulator, so both builds show only the WireGuard and DNS
profile options there. The Simulator is fine for the UI and for creating the files. To see the
tunnel, the WireGuard config or the DNS profile actually change your traffic, use a real iPhone.

## Build without signing

This is what CI runs:

```bash
cd apple
xcodebuild -project OneDot.xcodeproj -scheme OneDotIOS -sdk iphoneos -configuration Release CODE_SIGNING_ALLOWED=NO build
xcodebuild -project OneDot.xcodeproj -scheme OneDotIOSFree -sdk iphoneos -configuration Release CODE_SIGNING_ALLOWED=NO build
```

## Known limitations

- In the full build, **1.1.1.1 with WARP** mode doesn't run WireGuard yet. The packet tunnel runs the
  same local DPI-bypass proxy with 1.1.1.1 DoH as **Fast DPI Bypass + 1.1.1.1**. The WARP account is
  passed to the extension but not used. For real WARP on an iPhone, use the WireGuard option.
- The switch shows *Connected* as soon as the tunnel start is requested. It doesn't follow the
  tunnel's real status. **1.1.1.1 Encrypted DNS** mode shows *Connected* before you've turned the
  settings on in Settings, and switching off doesn't remove them.
- The DNS profile is unsigned, and the profiles for the three filters share the same payload UUIDs.
- The WARP device's keys are stored in the app's preferences inside its sandbox, and the last
  generated `.conf` is kept in the app's temporary folder.
- OneDot Free has no app icon yet. The full build's icon (with dark and tinted variants) is in
  `apple/Resources/OneDotIOS.xcassets`.
