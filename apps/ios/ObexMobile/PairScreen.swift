import SwiftUI
import UIKit

struct PairScreenView: View {
    @Binding var pairURI: String
    let rePairing: Bool
    let busy: Bool
    let errorMessage: String
    let onPair: () -> Void
    let onCancel: () -> Void
    let onOpenBreakGlass: () -> Void

    private var canPair: Bool {
        !busy && !pairURI.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    var body: some View {
        VStack(spacing: 0) {
            Spacer(minLength: 24)

            Text(rePairing ? "Switch computer" : "Connect computer")
                .font(.system(size: 24, weight: .medium))
                .foregroundStyle(ObexTheme.ink)
                .padding(.bottom, 28)

            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    TextField(
                        "obex://pair?…",
                        text: $pairURI,
                        prompt: Text("obex://pair?…").foregroundColor(ObexTheme.inkMute)
                    )
                    .font(.system(size: 14, design: .monospaced))
                    .foregroundStyle(ObexTheme.ink)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .padding(.vertical, 14)

                    Button("Paste") {
                        if let clip = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines), !clip.isEmpty {
                            pairURI = clip
                        }
                    }
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(ObexTheme.inkDim)
                    .frame(minHeight: 44)
                    .padding(.leading, 8)
                    .buttonStyle(.plain)
                }
                ObexDivider()
            }
            .padding(.bottom, 22)

            ObexCTAButton(
                title: busy ? "Pairing…" : "Pair",
                fill: ObexTheme.ink,
                foreground: ObexTheme.inkDark,
                disabled: !canPair,
                action: onPair
            )
            .padding(.bottom, 10)

            ObexCTAButton(
                title: "Emergency kill-switch (offline)",
                fill: ObexTheme.surfaceMuted,
                foreground: ObexTheme.ink,
                action: onOpenBreakGlass
            )
            .padding(.bottom, 10)

            if rePairing {
                Button("Cancel", action: onCancel)
                    .font(.system(size: 15))
                    .foregroundStyle(ObexTheme.inkDim)
                    .frame(maxWidth: .infinity, minHeight: 44)
                    .buttonStyle(.plain)
                    .padding(.bottom, 8)
            }

            if !errorMessage.isEmpty {
                Text(errorMessage)
                    .font(.system(size: 13))
                    .foregroundStyle(ObexTheme.ember)
                    .multilineTextAlignment(.center)
                    .padding(.top, 4)
            }

            Spacer(minLength: 40)
        }
        .padding(.horizontal, 20)
    }
}
