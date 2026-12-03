import Foundation

/// Whether this build can run OneDot's own packet tunnel, i.e. the in-app VPN switch.
///
/// The tunnel needs Apple's Network Extension capability, which only paid Apple Developer Program teams
/// get. The free Personal Team build (`OneDotIOSFree`) therefore ships without the tunnel extension.
public enum InAppTunnelAvailability: Equatable, Sendable {
    case available(providerBundleIdentifier: String)
    case unavailable(Reason)

    public enum Reason: Equatable, Sendable {
        /// No packet tunnel extension is embedded in the app (the free Personal Team build).
        case extensionNotEmbedded
        /// The extension is embedded, but Network Extension providers don't run in the iOS Simulator.
        case simulator
    }

    public static let packetTunnelExtensionPoint = "com.apple.networkextension.packet-tunnel"

    public var isAvailable: Bool {
        if case .available = self { return true }
        return false
    }

    /// Decides from the Info.plist dictionaries of the app's embedded `.appex` bundles.
    public static func evaluate(embeddedExtensionInfo: [[String: Any]], isSimulator: Bool) -> InAppTunnelAvailability {
        let tunnelBundleID = embeddedExtensionInfo.lazy.compactMap { info -> String? in
            let ext = info["NSExtension"] as? [String: Any]
            guard ext?["NSExtensionPointIdentifier"] as? String == packetTunnelExtensionPoint else { return nil }
            return info["CFBundleIdentifier"] as? String
        }.first
        guard let tunnelBundleID else {
            return .unavailable(.extensionNotEmbedded)
        }
        return isSimulator ? .unavailable(.simulator) : .available(providerBundleIdentifier: tunnelBundleID)
    }

    /// Inspects the app extensions embedded in `bundle`'s `PlugIns` folder.
    public static func detect(in bundle: Bundle = .main) -> InAppTunnelAvailability {
        var infos: [[String: Any]] = []
        if let plugIns = bundle.builtInPlugInsURL,
           let items = try? FileManager.default.contentsOfDirectory(at: plugIns, includingPropertiesForKeys: nil) {
            for url in items where url.pathExtension == "appex" {
                if let info = Bundle(url: url)?.infoDictionary {
                    infos.append(info)
                }
            }
        }
        #if targetEnvironment(simulator)
        return evaluate(embeddedExtensionInfo: infos, isSimulator: true)
        #else
        return evaluate(embeddedExtensionInfo: infos, isSimulator: false)
        #endif
    }
}
