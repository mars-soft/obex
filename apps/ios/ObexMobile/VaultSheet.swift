import SwiftUI

private enum VaultRoute {
    case list
    case picker
    case add(ProviderCatalogItem)
}

struct VaultSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var route: VaultRoute = .list
    @State private var creds: [VaultCredMeta] = VaultStore.shared.listCredentials()
    @State private var statusText = ""
    @State private var statusOK = true
    @State private var searchQuery = ""
    var onChanged: () -> Void

    var body: some View {
        ObexSheetContainer {
            switch route {
            case .list:
                vaultListView
            case .picker:
                providerPickerView
            case .add(let prov):
                AddTokenDarkView(
                    provider: prov,
                    onBack: { route = .picker },
                    onSaved: {
                        creds = VaultStore.shared.listCredentials()
                        statusOK = true
                        statusText = "Saved \(prov.name) token in Keychain"
                        onChanged()
                        route = .list
                    }
                )
            }
        }
        .onAppear {
            creds = VaultStore.shared.listCredentials()
        }
    }

    private var vaultListView: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("Phone Token Vault")
                    .font(.system(size: 18, weight: .medium))
                    .foregroundStyle(ObexTheme.ink)
                Spacer()
                Button("Done") { dismiss() }
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(ObexTheme.inkDim)
                    .buttonStyle(.plain)
            }

            Text("\(VaultStore.shared.protectionLabel())  ·  Host-bound HTTPS")
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(ObexTheme.live)
                .padding(.top, 3)
                .padding(.bottom, 8)

            if !statusText.isEmpty {
                Text(statusText)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(statusOK ? ObexTheme.live : ObexTheme.ember)
                    .padding(.bottom, 8)
            }

            Text("Stored Tokens (\(creds.count))")
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(ObexTheme.inkMute)
                .padding(.bottom, 4)

            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    if creds.isEmpty {
                        Text("No break-glass tokens stored on this phone yet.\nAdd dedicated scoped tokens here so you can contain incidents directly over cellular.")
                            .font(.system(size: 13))
                            .foregroundStyle(ObexTheme.inkDim)
                            .padding(.vertical, 10)
                    } else {
                        ForEach(Array(creds.enumerated()), id: \.element.id) { idx, cred in
                            if idx > 0 { ObexDivider() }
                            tokenRow(cred)
                        }
                    }
                }
            }
            .frame(maxHeight: .infinity)
            .padding(.bottom, 12)

            ObexCTAButton(
                title: "Add break-glass token",
                fill: ObexTheme.ink,
                foreground: ObexTheme.inkDark
            ) {
                searchQuery = ""
                route = .picker
            }
        }
        .padding(.horizontal, 22)
        .padding(.bottom, 22)
    }

    private func tokenRow(_ cred: VaultCredMeta) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .center) {
                Text(cred.label.isEmpty ? cred.id : cred.label)
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(ObexTheme.ink)
                Spacer()
                Text(cred.provider.uppercased())
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(ObexTheme.live)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(ObexTheme.surfaceMuted)
                    .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            Text("ref: \(cred.id)  ·  hosts: \(cred.allowedHosts.joined(separator: ", "))")
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(ObexTheme.inkMute)
                .padding(.bottom, 6)

            HStack(spacing: 10) {
                Button {
                    Task { await testCred(cred) }
                } label: {
                    Text("Test token")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(ObexTheme.ink)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                        .background(ObexTheme.surfaceMuted)
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
                .buttonStyle(.plain)

                Button {
                    VaultStore.shared.deleteCredential(id: cred.id)
                    creds = VaultStore.shared.listCredentials()
                    statusOK = true
                    statusText = "Deleted \(cred.id)"
                    onChanged()
                } label: {
                    Text("Delete")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(ObexTheme.ember)
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)
                }
                .buttonStyle(.plain)

                Spacer()
            }
        }
        .padding(.vertical, 10)
    }

    private var providerPickerView: some View {
        let allProviders = VaultStore.shared.loadProviders().filter { $0.authMode != "portal-only" }
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let filtered = q.isEmpty ? allProviders : allProviders.filter {
            $0.name.lowercased().contains(q) || $0.id.lowercased().contains(q) || $0.category.lowercased().contains(q)
        }

        return VStack(alignment: .leading, spacing: 0) {
            HStack {
                Button("‹ Vault") { route = .list }
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(ObexTheme.inkDim)
                    .buttonStyle(.plain)
                Spacer()
                Text("Choose Provider (\(allProviders.count))")
                    .font(.system(size: 16, weight: .medium))
                    .foregroundStyle(ObexTheme.ink)
                Spacer()
                Button("Close") { dismiss() }
                    .font(.system(size: 14))
                    .foregroundStyle(ObexTheme.inkMute)
                    .buttonStyle(.plain)
            }
            .padding(.bottom, 12)

            ObexMonoField(placeholder: "Search providers…", text: $searchQuery)
                .padding(.bottom, 10)

            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(filtered.enumerated()), id: \.element.id) { idx, p in
                        if idx > 0 { ObexDivider() }
                        Button {
                            route = .add(p)
                        } label: {
                            VStack(alignment: .leading, spacing: 3) {
                                Text("\(p.name)  ·  \(p.category)")
                                    .font(.system(size: 15, weight: .medium))
                                    .foregroundStyle(ObexTheme.ink)
                                Text(p.allowedHosts.isEmpty ? "custom https host" : p.allowedHosts.joined(separator: ", "))
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(ObexTheme.inkMute)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.vertical, 10)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .padding(.horizontal, 22)
        .padding(.bottom, 20)
    }

    private func testCred(_ cred: VaultCredMeta) async {
        let providers = VaultStore.shared.loadProviders()
        guard let prov = providers.first(where: { $0.id == cred.provider }) else {
            statusOK = false
            statusText = "Unknown provider \(cred.provider)"
            return
        }
        statusOK = true
        statusText = "Testing \(cred.id) directly over HTTPS…"
        do {
            let authCtx = try await VaultStore.shared.authenticate(reason: "Verify break-glass token \(cred.id)")
            let result = try await Task.detached(priority: .userInitiated) {
                let (meta, secret) = try VaultStore.shared.decryptCredential(id: cred.id, authContext: authCtx, reason: "Verify \(cred.id)")
                return ObexCoreBridge.testCredential(meta: meta, secret: secret, prov: prov)
            }.value
            statusOK = result.0
            statusText = "\(cred.id): \(result.1)"
        } catch {
            statusOK = false
            statusText = "\(cred.id): \(error.localizedDescription)"
        }
    }
}

private struct AddTokenDarkView: View {
    let provider: ProviderCatalogItem
    let onBack: () -> Void
    let onSaved: () -> Void

    @State private var refId = ""
    @State private var token = ""
    @State private var secretKey = ""
    @State private var customHost = ""
    @State private var errorMsg = ""

    private var isAws: Bool { provider.authMode == "aws-sigv4" }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Button("‹ Providers", action: onBack)
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(ObexTheme.inkDim)
                    .buttonStyle(.plain)
                Spacer()
            }
            .padding(.bottom, 8)

            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Add \(provider.name) token")
                        .font(.system(size: 17, weight: .medium))
                        .foregroundStyle(ObexTheme.ink)

                    Text("Scopes: \(provider.leastPrivilegeScopes.isEmpty ? "Break-glass minimal scope" : provider.leastPrivilegeScopes)")
                        .font(.system(size: 12))
                        .foregroundStyle(ObexTheme.inkDim)

                    if let url = URL(string: provider.tokenSetupUrl), provider.tokenSetupUrl.hasPrefix("https://") {
                        Link("Open token setup page ↗", destination: url)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(ObexTheme.live)
                            .padding(.vertical, 2)
                    }

                    ObexMonoField(placeholder: "Credential ref ID", text: $refId)

                    if isAws {
                        ObexMonoField(placeholder: "AWS Access Key ID", text: $token)
                        ObexMonoField(placeholder: "AWS Secret Access Key", text: $secretKey, secret: true)
                    } else {
                        ObexMonoField(
                            placeholder: provider.authMode == "basic" ? "email:api_key or sid:token" : "API Token",
                            text: $token,
                            secret: true
                        )
                    }

                    if provider.allowCustomHost == true {
                        ObexMonoField(placeholder: "Custom HTTPS host (e.g. vault.example.com)", text: $customHost)
                    }

                    if !errorMsg.isEmpty {
                        Text(errorMsg)
                            .font(.system(size: 12))
                            .foregroundStyle(ObexTheme.ember)
                    }
                }
            }
            .padding(.bottom, 12)

            ObexCTAButton(
                title: "Encrypt & save in Keychain",
                fill: ObexTheme.ember,
                foreground: ObexTheme.ink
            ) {
                Task { await save() }
            }
        }
        .padding(.horizontal, 22)
        .padding(.bottom, 22)
        .onAppear {
            if refId.isEmpty { refId = "\(provider.id)-breakglass" }
        }
    }

    private func save() async {
        let ref = refId.trimmingCharacters(in: .whitespacesAndNewlines)
        let tok = token.trimmingCharacters(in: .whitespacesAndNewlines)
        let sec = secretKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !ref.isEmpty, !tok.isEmpty, (!isAws || !sec.isEmpty) else {
            errorMsg = "Fill all required credential fields"
            return
        }
        let custom = customHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let hosts = custom.isEmpty ? provider.allowedHosts : [custom]
        guard !hosts.isEmpty else {
            errorMsg = "Enter an allowed HTTPS host"
            return
        }
        do {
            _ = try await VaultStore.shared.authenticate(reason: "Save \(provider.name) break-glass token")
            let meta = VaultCredMeta(
                id: ref,
                provider: provider.id,
                label: "\(provider.name) (\(ref))",
                authMode: provider.authMode,
                authHeader: provider.authHeader ?? "Authorization",
                authPrefix: provider.authPrefix ?? "Bearer ",
                allowedHosts: hosts,
                createdAt: Int64(Date().timeIntervalSince1970 * 1000),
                protection: nil
            )
            try await Task.detached(priority: .userInitiated) {
                try VaultStore.shared.saveCredential(
                    meta: meta,
                    secret: VaultSecret(token: tok, secretKey: sec, sessionToken: "")
                )
            }.value
            onSaved()
        } catch {
            errorMsg = error.localizedDescription
        }
    }
}
