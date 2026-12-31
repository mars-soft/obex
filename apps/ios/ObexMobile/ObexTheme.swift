import SwiftUI

enum ObexTheme {
    static let bg = Color(red: 6 / 255, green: 7 / 255, blue: 13 / 255)
    static let sheetBg = Color(red: 14 / 255, green: 16 / 255, blue: 25 / 255)
    static let surfaceMuted = Color(red: 22 / 255, green: 25 / 255, blue: 38 / 255)
    static let ink = Color(red: 244 / 255, green: 239 / 255, blue: 233 / 255)
    static let inkDark = Color(red: 6 / 255, green: 7 / 255, blue: 13 / 255)
    static let inkDim = Color(red: 164 / 255, green: 168 / 255, blue: 188 / 255)
    static let inkMute = Color(red: 142 / 255, green: 147 / 255, blue: 168 / 255)
    static let inkFaint = Color(red: 84 / 255, green: 89 / 255, blue: 110 / 255)
    static let hairline = Color(red: 244 / 255, green: 239 / 255, blue: 233 / 255).opacity(0.10)
    static let ember = Color(red: 230 / 255, green: 58 / 255, blue: 46 / 255)
    static let emberTint = Color(red: 230 / 255, green: 58 / 255, blue: 46 / 255).opacity(0.14)
    static let live = Color(red: 52 / 255, green: 211 / 255, blue: 153 / 255)
    static let cool = Color(red: 96 / 255, green: 165 / 255, blue: 250 / 255)
    static let coolTint = Color(red: 96 / 255, green: 165 / 255, blue: 250 / 255).opacity(0.12)
    static let warn = Color(red: 224 / 255, green: 173 / 255, blue: 72 / 255)
    static let warnTint = Color(red: 224 / 255, green: 173 / 255, blue: 72 / 255).opacity(0.12)
    static let inkTint = Color(red: 244 / 255, green: 239 / 255, blue: 233 / 255).opacity(0.08)

    static func formatAlg(_ raw: String) -> String {
        switch raw.lowercased() {
        case "ssh-rsa": return "RSA"
        case "rsa-2048": return "RSA-2048"
        case "rsa-4096": return "RSA-4096"
        case "ssh-ed25519", "eddsa", "ed25519": return "Ed25519"
        case "ecdsa-p256", "ecdsa-256", "ecdsa-sha2-nistp256": return "ECDSA P-256"
        case "es256": return "ES256 (P-256)"
        case "ecdsa-p384", "ecdsa-384", "ecdsa-sha2-nistp384", "es384": return "ECDSA-384"
        case "ecdsa-p521", "ecdsa-521", "ecdsa-sha2-nistp521", "es512": return "ECDSA-521"
        case "dsa", "ssh-dss": return "DSA"
        case "dh-deprecated": return "Weak DH"
        case "ec-pairing": return "EC Pairing"
        case "ecdh-p256": return "ECDH P-256"
        case "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com": return "PQ-Hybrid"
        case "wireguard": return "WireGuard"
        case "wireguard-psk256": return "WG-PSK"
        case "aes-256-gcm": return "AES-GCM"
        case "aes-256-cbc": return "AES-CBC"
        case "aes-128-gcm": return "AES-128"
        case "aes-128-cbc": return "AES-128-CBC"
        case "chacha20-poly1305": return "ChaCha20"
        case "xchacha20-poly1305": return "XChaCha20"
        case "hs256": return "HMAC-256"
        case "hs384": return "HMAC-384"
        case "hs512": return "HMAC-512"
        case "rs256": return "RS256"
        case "x25519": return "X25519"
        case "x25519mlkem768": return "PQ-Hybrid"
        case "secp256r1mlkem768": return "PQ-P256"
        case "secp384r1mlkem1024": return "PQ-P384"
        case "tls-1.0": return "TLS 1.0"
        case "tls-1.1": return "TLS 1.1"
        case "tls-1.2": return "TLS 1.2"
        case "ml-dsa-65": return "ML-DSA-65"
        case "ml-dsa-87": return "ML-DSA-87"
        case "ml-kem-768": return "ML-KEM-768"
        case "sha1", "sha-1": return "SHA-1"
        case "md5": return "MD5"
        case "age-x25519": return "Age-X25519"
        case "age-x25519-pq": return "Age-PQ"
        case "fernet": return "Fernet"
        default: return raw
        }
    }

    static func profileDisplayName(_ id: String) -> String {
        switch id {
        case "pq-hybrid-2026": return "Normal"
        case "rsa-evict-2026": return "Replace RSA"
        case "pqc-evict-2026": return "Quantum-ready"
        case "symmetric-lockdown": return "Emergency lockdown"
        default: return id
        }
    }

    static func profileAccentColor(_ id: String) -> Color {
        switch id {
        case "rsa-evict-2026": return cool
        case "pqc-evict-2026": return warn
        case "symmetric-lockdown": return ember
        default: return ink
        }
    }
}

struct ObexDivider: View {
    var body: some View {
        Rectangle()
            .fill(ObexTheme.hairline)
            .frame(height: 1)
    }
}

struct ObexPressButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed ? 0.975 : 1.0)
            .opacity(configuration.isPressed ? 0.86 : 1.0)
            .animation(.easeOut(duration: 0.1), value: configuration.isPressed)
    }
}

struct ObexCTAButton: View {
    let title: String
    let fill: Color
    let foreground: Color
    var disabled: Bool = false
    var minHeight: CGFloat = 50
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 15, weight: .medium))
                .tracking(0.2)
                .lineLimit(1)
                .minimumScaleFactor(0.85)
                .foregroundStyle(disabled ? ObexTheme.inkMute : foreground)
                .frame(maxWidth: .infinity, minHeight: minHeight)
                .padding(.horizontal, 14)
                .background(disabled ? ObexTheme.surfaceMuted : fill)
                .clipShape(RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(ObexPressButtonStyle())
        .disabled(disabled)
    }
}

struct ObexMonoField: View {
    let placeholder: String
    @Binding var text: String
    var secret: Bool = false

    var body: some View {
        Group {
            if secret {
                SecureField(placeholder, text: $text, prompt: Text(placeholder).foregroundColor(ObexTheme.inkMute))
                    .textContentType(.oneTimeCode)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            } else {
                TextField(placeholder, text: $text, prompt: Text(placeholder).foregroundColor(ObexTheme.inkMute))
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
        }
        .font(.system(size: 14, design: .monospaced))
        .foregroundStyle(ObexTheme.ink)
        .padding(.horizontal, 12)
        .padding(.vertical, 12)
        .background(ObexTheme.surfaceMuted)
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }
}

struct ObexSheetContainer<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(spacing: 0) {
            Capsule()
                .fill(ObexTheme.inkFaint.opacity(0.6))
                .frame(width: 36, height: 4)
                .padding(.top, 10)
                .padding(.bottom, 10)
            content()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .background(ObexTheme.sheetBg.ignoresSafeArea())
        .preferredColorScheme(.dark)
    }
}

enum ConnectionState {
    case idle
    case connecting
    case live
    case error

    var dotColor: Color {
        switch self {
        case .live: return ObexTheme.live
        case .connecting: return ObexTheme.warn
        case .error: return ObexTheme.ember
        case .idle: return ObexTheme.inkFaint
        }
    }

    var label: String {
        switch self {
        case .live: return "Connected"
        case .connecting: return "Connecting…"
        case .error: return "Disconnected"
        case .idle: return "Idle"
        }
    }
}

struct ObexTopBar: View {
    let connState: ConnectionState
    let onTapStatus: () -> Void
    let onTapOverflow: () -> Void

    var body: some View {
        ZStack {
            HStack {
                Button(action: onTapStatus) {
                    HStack(spacing: 8) {
                        Circle()
                            .fill(connState.dotColor)
                            .frame(width: 8, height: 8)
                        Text("obex")
                            .font(.system(size: 18, weight: .medium))
                            .tracking(0.6)
                            .foregroundStyle(ObexTheme.ink)
                    }
                    .frame(minHeight: 44)
                }
                .buttonStyle(.plain)

                Spacer()

                Button(action: onTapOverflow) {
                    Text("•••")
                        .font(.system(size: 18))
                        .foregroundStyle(ObexTheme.inkDim)
                        .frame(minWidth: 48, minHeight: 44)
                }
                .buttonStyle(.plain)
            }

            Image("mars_mark")
                .resizable()
                .aspectRatio(contentMode: .fit)
                .frame(width: 46, height: 33)
                .accessibilityLabel("MARS Software")
        }
        .padding(.horizontal, 20)
        .padding(.top, 8)
        .padding(.bottom, 6)
        .background(ObexTheme.bg)
    }
}
