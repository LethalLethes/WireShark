import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @State private var packets: [PacketRecord] = []
    @State private var selectedPacket: PacketRecord?
    @State private var showingImporter = false
    @State private var searchText = ""
    @State private var errorMessage: String?
    @State private var fileName = "No capture loaded"
    @StateObject private var tunnel = TunnelController()

    private var filteredPackets: [PacketRecord] {
        guard !searchText.isEmpty else { return packets }
        return packets.filter {
            $0.source.localizedCaseInsensitiveContains(searchText) ||
            $0.destination.localizedCaseInsensitiveContains(searchText) ||
            $0.proto.localizedCaseInsensitiveContains(searchText) ||
            $0.summary.localizedCaseInsensitiveContains(searchText)
        }
    }

    var body: some View {
        TabView {
            analyzerView
                .tabItem { Label("Analyzer", systemImage: "list.bullet.rectangle") }
            liveCaptureView
                .tabItem { Label("Live Capture", systemImage: "dot.radiowaves.left.and.right") }
            aboutView
                .tabItem { Label("About", systemImage: "info.circle") }
        }
        .tint(.cyan)
        .sheet(item: $selectedPacket) { packet in
            PacketDetailView(packet: packet)
        }
        .fileImporter(isPresented: $showingImporter, allowedContentTypes: [.data], allowsMultipleSelection: false) { result in
            loadCapture(result)
        }
        .alert("Unable to open capture", isPresented: Binding(
            get: { errorMessage != nil },
            set: { if !$0 { errorMessage = nil } }
        )) {
            Button("OK", role: .cancel) { errorMessage = nil }
        } message: {
            Text(errorMessage ?? "")
        }
    }

    private var analyzerView: some View {
        NavigationStack {
            VStack(spacing: 0) {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("PCAP ANALYZER")
                                .font(.caption.weight(.bold))
                                .foregroundStyle(.cyan)
                            Text(fileName)
                                .font(.subheadline)
                                .lineLimit(1)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button {
                            showingImporter = true
                        } label: {
                            Label("Open PCAP", systemImage: "folder")
                                .font(.subheadline.weight(.semibold))
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    HStack(spacing: 12) {
                        statCard("Packets", value: "\(packets.count)")
                        statCard("TCP", value: "\(packets.filter { $0.proto == "TCP" }.count)")
                        statCard("UDP", value: "\(packets.filter { $0.proto == "UDP" }.count)")
                    }
                }
                .padding()

                if packets.isEmpty {
                    ContentUnavailableView(
                        "No capture loaded",
                        systemImage: "doc.text.magnifyingglass",
                        description: Text("Open a .pcap file to inspect packets stored in a capture.")
                    )
                } else {
                    List(filteredPackets) { packet in
                        Button {
                            selectedPacket = packet
                        } label: {
                            PacketRow(packet: packet)
                        }
                        .buttonStyle(.plain)
                        .listRowBackground(Color(uiColor: .secondarySystemBackground))
                    }
                    .listStyle(.plain)
                    .searchable(text: $searchText, prompt: "Filter IP or protocol")
                }
            }
            .background(Color(uiColor: .systemBackground))
            .navigationTitle("iWire")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    private var liveCaptureView: some View {
        NavigationStack {
            VStack(spacing: 18) {
                Image(systemName: tunnel.isActive ? "dot.radiowaves.left.and.right" : "waveform.path")
                    .font(.system(size: 54))
                    .foregroundStyle(tunnel.isActive ? .green : .cyan)
                Text("Live Capture").font(.title2.bold())
                Text(tunnel.statusText)
                    .font(.subheadline).foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                HStack(spacing: 12) {
                    statCard("Packets", value: "\(tunnel.packetCount)")
                    statCard("Data", value: ByteCountFormatter.string(fromByteCount: Int64(tunnel.byteCount), countStyle: .memory))
                }
                if !tunnel.protocolCounts.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Protocols").font(.headline)
                        ForEach(tunnel.protocolCounts.keys.sorted(), id: \.self) { key in
                            HStack {
                                Text(key)
                                Spacer()
                                Text("\(tunnel.protocolCounts[key] ?? 0)").monospacedDigit().foregroundStyle(.secondary)
                            }
                        }
                    }
                    .padding().frame(maxWidth: .infinity, alignment: .leading)
                    .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 12))
                }
                Button {
                    if tunnel.isActive { tunnel.stop() } else { tunnel.start() }
                } label: {
                    Label(tunnel.isActive ? "Stop Capture" : "Start Capture",
                          systemImage: tunnel.isActive ? "stop.fill" : "play.fill")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(tunnel.isActive ? .red : .cyan)
                .disabled(tunnel.isStarting)
                VStack(alignment: .leading, spacing: 6) {
                    Label("Test mode: internet access will be interrupted while capture is active.", systemImage: "exclamationmark.triangle.fill")
                        .font(.footnote.weight(.semibold)).foregroundStyle(.orange)
                    Text("This prototype reads packets from its own Packet Tunnel but does not forward them. Stop capture to restore connectivity. LocalDevVPN is not modified.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                .padding().background(.thinMaterial, in: RoundedRectangle(cornerRadius: 12))
                Spacer()
            }
            .padding(24)
            .navigationTitle("Live Capture")
            .task {\n                while !Task.isCancelled {\n                    tunnel.refreshStatus()\n                    try? await Task.sleep(for: .seconds(1))\n                }\n            }
        }
    }

    private var aboutView: some View {
        NavigationStack {
            List {
                Section("iWire") {
                    LabeledContent("Version", value: "0.1.0")
                    LabeledContent("Platform", value: "iOS")
                    LabeledContent("Framework", value: "SwiftUI")
                }
                Section("Current support") {
                    Label("Classic PCAP (microsecond and nanosecond)", systemImage: "checkmark.circle.fill")
                    Label("Ethernet / IPv4 packet summary", systemImage: "checkmark.circle.fill")
                    Label("TCP, UDP and ICMP identification", systemImage: "checkmark.circle.fill")
                    Label("PCAPNG and live capture", systemImage: "clock")
                }
            }
            .navigationTitle("About")
        }
    }

    private func statCard(_ title: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.title3.monospacedDigit().bold())
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(Color(uiColor: .secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))
    }

    private func loadCapture(_ result: Result<[URL], Error>) {
        do {
            guard let url = try result.get().first else { return }
            let accessed = url.startAccessingSecurityScopedResource()
            defer { if accessed { url.stopAccessingSecurityScopedResource() } }
            let data = try Data(contentsOf: url)
            packets = try PCAPParser.parse(data)
            fileName = url.lastPathComponent
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

private struct PacketRow: View {
    let packet: PacketRecord

    var body: some View {
        HStack(spacing: 12) {
            Text(String(format: "%04d", packet.number))
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .frame(width: 42, alignment: .leading)
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(packet.proto).font(.caption.bold()).foregroundStyle(.cyan)
                    Spacer()
                    Text(ByteCountFormatter.string(fromByteCount: Int64(packet.length), countStyle: .memory))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Text("\(packet.source)  →  \(packet.destination)")
                    .font(.system(.caption, design: .monospaced))
                    .lineLimit(1)
                Text(packet.summary).font(.caption2).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 4)
    }
}

private struct PacketDetailView: View {
    let packet: PacketRecord
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section("Packet") {
                    LabeledContent("Number", value: "\(packet.number)")
                    LabeledContent("Time", value: packet.timestamp.formatted(date: .abbreviated, time: .standard))
                    LabeledContent("Protocol", value: packet.proto)
                    LabeledContent("Length", value: "\(packet.length) bytes")
                }
                Section("Endpoints") {
                    LabeledContent("Source", value: packet.source)
                    LabeledContent("Destination", value: packet.destination)
                }
                Section("Hex dump") {
                    Text(packet.hex.isEmpty ? "No data" : packet.hex)
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
            .navigationTitle("Packet #\(packet.number)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                }
            }
        }
    }
}
