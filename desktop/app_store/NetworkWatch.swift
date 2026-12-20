import Darwin
import Dispatch
import Foundation
import Network

struct NetworkState: Encodable {
    let timestamp: TimeInterval
    let status: String
    let interfaces: [String]
}

let monitor = NWPathMonitor()
let networkQueue = DispatchQueue(label: "TCP Network Watch")
let interfaceTypes: [(NWInterface.InterfaceType, String)] = [
    (.wifi, "Wi-Fi"),
    (.wiredEthernet, "Ethernet"),
    (.cellular, "Cellular"),
    (.loopback, "Loopback"),
    (.other, "Other"),
]

monitor.pathUpdateHandler = { path in
    let status: String
    switch path.status {
    case .satisfied: status = "Connection available"
    case .unsatisfied: status = "Connection unavailable"
    case .requiresConnection: status = "Connection required"
    @unknown default: status = "Connection status unavailable"
    }

    let state = NetworkState(
        timestamp: Date().timeIntervalSince1970,
        status: status,
        interfaces: interfaceTypes.compactMap { type, name in
            path.usesInterfaceType(type) ? name : nil
        }
    )
    do {
        let bytes = try JSONEncoder().encode(state)
        try FileHandle.standardOutput.write(contentsOf: bytes + Data([0x0a]))
    } catch {
        exit(EXIT_FAILURE)
    }
}

// The parent holds this pipe open for the duration of Call Watch.
DispatchQueue.global().async {
    _ = try? FileHandle.standardInput.read(upToCount: 1)
    monitor.cancel()
    exit(EXIT_SUCCESS)
}

monitor.start(queue: networkQueue)
dispatchMain()
