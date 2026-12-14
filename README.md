# iWire

A SwiftUI-based iOS packet-capture viewer and analyzer.

## Current status

This is the initial 0.1.0 foundation.

- **PCAP Analyzer:** imports classic PCAP files (microsecond and nanosecond timestamps), lists packets, filters by IP/protocol, and shows packet metadata plus a hex view.
- **Live Capture:** interface placeholder only. Actual device traffic capture is not enabled in this build.
- **PCAPNG:** not implemented yet.

## iOS live-capture limitation

An ordinary iOS application cannot freely sniff all device traffic. A VPN-based implementation normally requires a Packet Tunnel Network Extension, the appropriate Apple Network Extension entitlement, a user-approved VPN configuration, and correctly provisioned signing. The app must not present the placeholder as working capture.

## Build an unsigned IPA with GitHub Actions

1. Open the **Actions** tab.
2. Select **iOS unsigned build**.
3. Choose **Run workflow** (or push a commit to `main`).
4. Open the completed run and download the `iWire-unsigned-IPA` artifact.
5. Sign the IPA with a compatible signing tool before installing it.

The workflow uses XcodeGen to generate the Xcode project and builds for the iOS device SDK without code signing. An unsigned IPA is not directly installable.

## Local project generation

Install XcodeGen, then run:

```sh
xcodegen generate
xcodebuild -project WireShark.xcodeproj -scheme WireShark -sdk iphoneos
```

## Roadmap

1. Expand protocol decoding (IPv6, DNS, DHCP, TLS metadata).
2. Add PCAPNG support.
3. Improve packet detail and hex/ASCII presentation.
4. Implement Live Capture only after the required Network Extension entitlement and provisioning are available.
