#if os(macOS)
    import AppKit
    import InformantCore
    import SwiftUI

    struct PromptView: View {
        let prompt: PromptRequest
        let countryName: String?
        let queued: Int
        var armDelay: TimeInterval = 1
        /// Nil when dismissed without a decision.
        let decide: (PromptDecision?) -> Void

        @State private var scope: PromptScope = .host
        /// Buttons start disabled so a click meant for another window cannot
        /// answer a prompt that just appeared.
        @State private var armed = false

        private var destination: String { prompt.hostname ?? prompt.remote.description }

        var body: some View {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 10) {
                    Image(nsImage: NSWorkspace.shared.icon(forFile: prompt.app.path))
                        .resizable().frame(width: 40, height: 40)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(prompt.app.displayName).font(.headline)
                        Text(
                            prompt.app.signed
                                ? (prompt.app.teamID.map { "Signed · Team \($0)" } ?? "Signed by Apple")
                                : "Unsigned / ad-hoc"
                        )
                        .font(.caption).foregroundColor(.secondary)
                    }
                    Spacer()
                    if queued > 0 { Text("+\(queued) more").font(.caption).foregroundColor(.secondary) }
                }
                VStack(alignment: .leading, spacing: 3) {
                    Text("wants to connect to").font(.caption).foregroundColor(.secondary)
                    Text(destination).font(.system(.title3, design: .monospaced)).lineLimit(1).truncationMode(.middle)
                    Text(
                        "\(prompt.remote.description) · \(prompt.proto.rawValue.uppercased()) \(prompt.remotePort)"
                            + (countryName.map { " · \($0)" } ?? "")
                    )
                    .font(.caption).foregroundColor(.secondary)
                    if prompt.held {
                        Text("Held by fail-closed mode until you decide.").font(.caption).foregroundColor(.orange)
                    }
                }
                Picker("Applies to", selection: $scope) {
                    if prompt.hostname != nil {
                        Text(destination).tag(PromptScope.host)
                        Text(Domain.registrable(destination)).tag(PromptScope.domain)
                    }
                    Text("IP \(prompt.remote.description)").tag(PromptScope.ip)
                    if prompt.country != nil {
                        Text("All of \(countryName ?? prompt.country!) (block only)").tag(PromptScope.country)
                    }
                }
                Text("Blocking applies to every app on this Mac: macOS only lets Informant filter by destination.")
                    .font(.caption2).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                HStack {
                    Button("Ignore") { decide(nil) }
                    Spacer()
                    Button("Allow Once") { decide(.allowOnce) }.disabled(!armed)
                    Button("Allow") { decide(.allowAlways(scope == .country ? .host : scope)) }
                        .disabled(!armed || scope == .country)
                    Button("Block") { decide(.block(scope)) }.disabled(!armed)
                }
            }
            .padding(16)
            .frame(width: 440)
            .onAppear {
                if prompt.hostname == nil { scope = .ip }
                DispatchQueue.main.asyncAfter(deadline: .now() + armDelay) { armed = true }
            }
        }
    }
#endif
