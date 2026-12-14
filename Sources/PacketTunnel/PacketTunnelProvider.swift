import NetworkExtension
import Foundation

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var packetCount = 0
    private var byteCount = 0
    private var protocolCounts: [String: Int] = [:]
    private let statsQueue = DispatchQueue(label: "com.lethallethes.iwire.packet-stats")

    override func startTunnel(options: [String : NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.0"])
        // Prototype capture route: packets are read by packetFlow but are not forwarded.
        // Internet access will be unavailable while this test tunnel is active.
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4
        settings.mtu = 1500

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { completionHandler(error); return }
            guard error == nil else { completionHandler(error); return }
            self.readPackets()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)? = nil) {
        let snapshot = statsQueue.sync { () -> [String: Any] in
            [
                "packets": packetCount,
                "bytes": byteCount,
                "protocols": protocolCounts
            ]
        }
        let data = try? JSONSerialization.data(withJSONObject: snapshot)
        completionHandler?(data)
    }

    private func readPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            self.statsQueue.async {
                for (index, packet) in packets.enumerated() {
                    self.packetCount += 1
                    self.byteCount += packet.count
                    let version = packet.first.map { $0 >> 4 } ?? 0
                    let proto: String
                    if version == 4, packet.count > 9 {
                        switch packet[9] {
                        case 1: proto = "ICMP"
                        case 6: proto = "TCP"
                        case 17: proto = "UDP"
                        default: proto = "IPv4"
                        }
                    } else if version == 6, packet.count > 6 {
                        switch packet[6] {
                        case 6: proto = "TCP"
                        case 17: proto = "UDP"
                        case 58: proto = "ICMPv6"
                        default: proto = "IPv6"
                        }
                    } else {
                        proto = "Other"
                    }
                    self.protocolCounts[proto, default: 0] += 1
                    _ = index
                }
            }
            // Deliberately no writePackets(): this capture-only prototype does not
            // provide upstream forwarding. A forwarding transport is a separate phase.
            self.readPackets()
        }
    }
}
