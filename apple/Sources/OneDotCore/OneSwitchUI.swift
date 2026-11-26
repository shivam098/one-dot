import SwiftUI

public enum OneDotTheme {
    public static func accentGradient(mode: BypassMode, connected: Bool) -> LinearGradient {
        guard connected else {
            return LinearGradient(
                colors: [Color(red: 0.36, green: 0.40, blue: 0.48), Color(red: 0.24, green: 0.27, blue: 0.34)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        }
        switch mode {
        case .warp:
            return LinearGradient(
                colors: [Color(red: 0.98, green: 0.42, blue: 0.16), Color(red: 0.94, green: 0.24, blue: 0.22)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        case .dpi:
            return LinearGradient(
                colors: [Color(red: 0.96, green: 0.51, blue: 0.13), Color(red: 0.88, green: 0.33, blue: 0.12)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        case .doh:
            return LinearGradient(
                colors: [Color(red: 0.16, green: 0.54, blue: 0.96), Color(red: 0.22, green: 0.36, blue: 0.88)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
        }
    }

    public static func formatBytes(_ bytes: Int64) -> String {
        let formatter = ByteCountFormatter()
        formatter.allowedUnits = [.useKB, .useMB, .useGB]
        formatter.countStyle = .binary
        return formatter.string(fromByteCount: bytes)
    }
}

public struct GiantOneSwitch: View {
    public let isConnected: Bool
    public let isConnecting: Bool
    public let mode: BypassMode
    public let action: () -> Void

    public init(
        isConnected: Bool,
        isConnecting: Bool,
        mode: BypassMode,
        action: @escaping () -> Void
    ) {
        self.isConnected = isConnected
        self.isConnecting = isConnecting
        self.mode = mode
        self.action = action
    }

    public var body: some View {
        Button(action: action) {
            ZStack(alignment: isConnected ? .trailing : .leading) {
                Capsule(style: .continuous)
                    .fill(OneDotTheme.accentGradient(mode: mode, connected: isConnected))
                    .frame(width: 152, height: 82)
                    .shadow(
                        color: isConnected ? Color.orange.opacity(0.38) : Color.black.opacity(0.18),
                        radius: isConnected ? 18 : 8,
                        x: 0,
                        y: 6
                    )

                Circle()
                    .fill(Color.white)
                    .frame(width: 68, height: 68)
                    .padding(7)
                    .overlay {
                        if isConnecting {
                            ProgressView()
                                .progressViewStyle(.circular)
                                .tint(.orange)
                        } else {
                            Image(systemName: isConnected ? "lock.shield.fill" : "power")
                                .font(.system(size: 24, weight: .bold))
                                .foregroundStyle(
                                    isConnected
                                        ? Color(red: 0.95, green: 0.36, blue: 0.16)
                                        : Color.secondary
                                )
                        }
                    }
            }
            .animation(.spring(response: 0.32, dampingFraction: 0.76), value: isConnected)
        }
        .buttonStyle(.plain)
        .disabled(isConnecting)
        .accessibilityLabel(isConnected ? "Disconnect protection" : "Connect protection")
    }
}

public struct TelemetrySummaryCard: View {
    public let snapshot: StatusSnapshot

    public init(snapshot: StatusSnapshot) {
        self.snapshot = snapshot
    }

    public var body: some View {
        VStack(spacing: 10) {
            HStack {
                Label(
                    snapshot.isConnected ? "Protected" : "Unprotected",
                    systemImage: snapshot.isConnected ? "checkmark.shield.fill" : "shield.slash"
                )
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(snapshot.isConnected ? .green : .secondary)

                Spacer()

                if let trace = snapshot.trace, !trace.colo.isEmpty {
                    Text("Edge: \(trace.colo) · \(trace.latencyMs) ms")
                        .font(.caption.monospacedDigit())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(.quaternary, in: Capsule())
                }
            }

            if snapshot.isConnected {
                Divider()
                HStack(spacing: 16) {
                    statColumn(
                        title: "WARP",
                        value: (snapshot.trace?.warpState ?? "off").uppercased()
                    )
                    Spacer()
                    statColumn(
                        title: "Exit IP",
                        value: snapshot.trace?.publicIP.isEmpty == false ? snapshot.trace!.publicIP : "—"
                    )
                    Spacer()
                    statColumn(
                        title: "Down / Up",
                        value: "\(OneDotTheme.formatBytes(snapshot.bytesDown)) / \(OneDotTheme.formatBytes(snapshot.bytesUp))"
                    )
                }
            }
        }
        .padding(14)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
    }

    private func statColumn(title: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.caption2)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.caption.weight(.semibold).monospacedDigit())
                .lineLimit(1)
        }
    }
}
