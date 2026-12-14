import Foundation
import NetworkExtension
import Combine

final class TunnelController: ObservableObject {
    @Published private(set) var isActive = false
    @Published private(set) var isStarting = false
    @Published private(set) var statusText = "Capture is stopped."
    @Published private(set) var packetCount = 0
    @Published private(set) var byteCount = 0
    @Published private(set) var protocolCounts: [String: Int] = [:]

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?

    init() {
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] _ in self?.refreshStatus() }
    }

    deinit {
        if let statusObserver { NotificationCenter.default.removeObserver(statusObserver) }
    }

    func refreshStatus() {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            DispatchQueue.main.async {
                guard let self else { return }
                if let error { self.statusText = error.localizedDescription; return }
                self.manager = managers?.first
                self.applyStatus()
                if self.isActive { self.fetchStats() }
            }
        }
    }

    func start() {
        guard !isStarting else { return }
        isStarting = true
        statusText = "Preparing VPN configuration…"
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            guard let self else { return }
            if let error { self.finish(error); return }
            let manager = managers?.first ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = "com.lethallethes.wireshark.PacketTunnel"
            proto.serverAddress = "iWire local packet capture"
            manager.protocolConfiguration = proto
            manager.localizedDescription = "iWire Live Capture"
            manager.isEnabled = true
            manager.saveToPreferences { saveError in
                if let saveError { self.finish(saveError); return }
                manager.loadFromPreferences { loadError in
                    if let loadError { self.finish(loadError); return }
                    do {
                        try manager.connection.startVPNTunnel()
                        DispatchQueue.main.async {
                            self.manager = manager
                            self.statusText = "Waiting for iOS VPN approval / tunnel startup…"
                            self.isStarting = false
                            self.refreshStatus()
                        }
                    } catch { self.finish(error) }
                }
            }
        }
    }

    func stop() {
        manager?.connection.stopVPNTunnel()
        isActive = false
        statusText = "Capture stopped."
    }

    private func finish(_ error: Error) {
        DispatchQueue.main.async {
            self.isStarting = false
            self.statusText = "Unable to start: \(error.localizedDescription)"
        }
    }

    private func applyStatus() {
        guard let status = manager?.connection.status else {
            isActive = false
            statusText = "Capture is stopped."
            return
        }
        isActive = status == .connected || status == .connecting
        switch status {
        case .connected: statusText = "Tunnel connected. Reading IP packets."
        case .connecting: statusText = "Connecting to Packet Tunnel…"
        case .disconnected: statusText = "Capture is stopped."
        case .disconnecting: statusText = "Stopping capture…"
        case .reasserting: statusText = "Reconnecting tunnel…"
        case .invalid: statusText = "VPN configuration is invalid."
        @unknown default: statusText = "Unknown VPN status."
        }
    }

    private func fetchStats() {
        guard let session = manager?.connection as? NETunnelProviderSession else { return }
        do {
            try session.sendProviderMessage(Data("stats".utf8)) { [weak self] data in
                guard let data,
                      let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
                else { return }
                DispatchQueue.main.async {
                    self?.packetCount = object["packets"] as? Int ?? 0
                    self?.byteCount = object["bytes"] as? Int ?? 0
                    self?.protocolCounts = object["protocols"] as? [String: Int] ?? [:]
                }
            }
        } catch {
            statusText = error.localizedDescription
        }
    }
}
