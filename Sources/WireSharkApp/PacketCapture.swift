import Foundation

struct PacketRecord: Identifiable {
    let id = UUID()
    let number: Int
    let timestamp: Date
    let source: String
    let destination: String
    let proto: String
    let length: Int
    let summary: String
    let hex: String
}

enum PCAPError: LocalizedError {
    case invalidFile
    case unsupportedFormat
    case truncatedFile

    var errorDescription: String? {
        switch self {
        case .invalidFile: return "The selected file is not a valid PCAP capture."
        case .unsupportedFormat: return "This capture format or link type is not supported yet."
        case .truncatedFile: return "The capture file ends unexpectedly."
        }
    }
}

enum PCAPParser {
    static func parse(_ data: Data) throws -> [PacketRecord] {
        guard data.count >= 24 else { throw PCAPError.invalidFile }

        let magic = data.prefix(4).map { String(format: "%02x", $0) }.joined()
        let littleEndian: Bool
        let nanos: Bool

        switch magic {
        case "d4c3b2a1": littleEndian = true; nanos = false
        case "a1b2c3d4": littleEndian = false; nanos = false
        case "4d3cb2a1": littleEndian = true; nanos = true
        case "a1b23c4d": littleEndian = false; nanos = true
        default: throw PCAPError.unsupportedFormat
        }

        let linkType = read32(data, 20, littleEndian)
        guard linkType == 1 else { throw PCAPError.unsupportedFormat }

        var offset = 24
        var packets: [PacketRecord] = []
        while offset < data.count {
            guard offset + 16 <= data.count else { throw PCAPError.truncatedFile }
            let seconds = read32(data, offset, littleEndian)
            let fraction = read32(data, offset + 4, littleEndian)
            let capturedLength = Int(read32(data, offset + 8, littleEndian))
            offset += 16

            guard capturedLength >= 0, capturedLength <= data.count - offset else {
                throw PCAPError.truncatedFile
            }
            let frame = data.subdata(in: offset..<(offset + capturedLength))
            offset += capturedLength

            let divisor = nanos ? 1_000_000_000.0 : 1_000_000.0
            let date = Date(timeIntervalSince1970: Double(seconds) + Double(fraction) / divisor)
            let decoded = decode(frame)
            packets.append(PacketRecord(
                number: packets.count + 1,
                timestamp: date,
                source: decoded.source,
                destination: decoded.destination,
                proto: decoded.proto,
                length: capturedLength,
                summary: decoded.summary,
                hex: frame.map { String(format: "%02X", $0) }.joined(separator: " ")
            ))
        }
        return packets
    }

    private static func read32(_ data: Data, _ offset: Int, _ little: Bool) -> UInt32 {
        let b = data[offset..<(offset + 4)].map { UInt32($0) }
        if little {
            return b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)
        }
        return (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]
    }

    private static func decode(_ frame: Data) -> (source: String, destination: String, proto: String, summary: String) {
        guard frame.count >= 14 else { return ("—", "—", "Ethernet", "Truncated Ethernet frame") }
        let type = UInt16(frame[12]) << 8 | UInt16(frame[13])
        guard type == 0x0800, frame.count >= 34 else {
            return ("—", "—", type == 0x86DD ? "IPv6" : "Ethernet", "Ethernet frame")
        }

        let ipStart = 14
        let versionAndLength = frame[ipStart]
        guard versionAndLength >> 4 == 4 else { return ("—", "—", "IPv4", "Invalid IPv4 header") }
        let headerLength = Int(versionAndLength & 0x0F) * 4
        guard frame.count >= ipStart + headerLength, headerLength >= 20 else {
            return ("—", "—", "IPv4", "Truncated IPv4 header")
        }

        let source = (0..<4).map { String(frame[ipStart + 12 + $0]) }.joined(separator: ".")
        let destination = (0..<4).map { String(frame[ipStart + 16 + $0]) }.joined(separator: ".")
        let protocolNumber = frame[ipStart + 9]
        let proto: String
        switch protocolNumber {
        case 1: proto = "ICMP"
        case 6: proto = "TCP"
        case 17: proto = "UDP"
        case 58: proto = "ICMPv6"
        default: proto = "IPv4"
        }
        return (source, destination, proto, "\(proto) packet")
    }
}
