import CryptoKit
import Darwin
import Foundation

// MARK: - IPC DTO Models (1:1 with WireTire Go daemon Unix socket JSON)

struct ProblemEdgeDTO: Codable, Equatable {
    let source: String
    let destination: String
    let result: String?
    let reason: String?
    let detail: String?
}

struct VerifiedExitDTO: Codable, Equatable {
    let node_id: String
    let egress_ip: String?
}

struct RouteRevDTO: Codable, Equatable {
    let revision: UInt64
    let relays: [String]?
    let exit_id: String
    let state: String
}

struct DesktopRouteDTO: Codable, Identifiable, Equatable {
    let route_id: String
    let name: String
    let owner_id: String?
    let active_revision: UInt64
    let latest_revision: UInt64
    let pinned_revision: UInt64?
    let relays: [String]?
    let exit_id: String
    let revisions: [RouteRevDTO]?

    let mode: String
    let vpn_state: String
    let socks_port: Int?
    let socks_addr: String?
    let autostart: Bool
    let autostart_mode: String?
    let is_primary_system: Bool?
    let traffic_blocked: Bool?
    let system_tun: String?
    let entry_endpoint: String?
    let tunnel_address: String?
    let dns_server: String?
    let human_summary: String?
    let last_error: String?
    let verified_exit: VerifiedExitDTO?
    let problem_edge: ProblemEdgeDTO?

    var id: String { route_id }

    var displayTitle: String {
        name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? route_id : name
    }

    var isSystemActive: Bool {
        mode == "system" && vpn_state != "off"
    }

    var isSystemConnected: Bool {
        mode == "system" && vpn_state == "connected"
    }

    var isSocksActive: Bool {
        mode == "socks5" && vpn_state != "off"
    }

    var isSocksConnected: Bool {
        mode == "socks5" && vpn_state == "connected"
    }

    var isAnyActive: Bool {
        mode != "off" && vpn_state != "off"
    }

    var isTransitioning: Bool {
        vpn_state == "connecting" || vpn_state == "verifying" || vpn_state == "retrying"
    }

    var hasNewerPublishedRevision: Bool {
        guard isAnyActive, let pinned = pinned_revision, pinned > 0 else { return false }
        return active_revision > pinned
    }
}

struct NodeDTO: Codable, Identifiable, Equatable {
    let node_id: String
    let label: String
    let endpoints: [String]?
    let enabled: Bool
    let raft_voter: Bool
    let can_relay: Bool
    let can_exit: Bool
    let can_controller: Bool
    let exit_tunnel_cidr: String?
    let exit_dns: String?
    let entry_unreachable: Bool?
    let preferred_entry_ip: String?
    let blocked_entry_ips: [String]?

    var id: String { node_id }

    var displayName: String {
        label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? node_id : label
    }
}

struct ObservationDTO: Codable, Identifiable, Equatable {
    let source: String
    let destination: String
    let channel: String
    let target_endpoint: String?
    let result: String
    let reason: String?
    let rtt_ms: Double
    let age_sec: Int64?
    let unidirectional_confirmed: Bool?
    let detail: String?

    var id: String { "\(source)->\(destination):\(channel)" }
}

struct PendingEnrollmentDTO: Codable, Identifiable, Equatable {
    let enrollment_id: String
    let kind: String
    let target_user_id: String
    let applicant_id: String
    let public_key_fingerprint: String
    let status: String

    var id: String { enrollment_id }
}

struct DeviceDTO: Codable, Identifiable, Equatable {
    let device_id: String
    let user_id: String
    let state: String
    let public_identity: String?
    let expires_at: String?

    var id: String { device_id }
}

struct UserDTO: Codable, Identifiable, Equatable {
    let user_id: String
    let role: String
    let enabled: Bool

    var id: String { user_id }
}

struct GrantDTO: Codable, Equatable {
    let principal_id: String
    let route_id: String
    let permissions: [String]?
    let expires_at: String?
}

struct OwnerManagementDTO: Codable, Equatable {
    let has_quorum: Bool
    let leader_id: String?
    let voter_count: Int
    let quorum_size: Int
    let has_local_ca: Bool
    let pending_enrollments: [PendingEnrollmentDTO]?
    let devices: [DeviceDTO]?
    let users: [UserDTO]?
    let grants: [GrantDTO]?
}

struct JoinSubmitDTO: Codable, Equatable {
    let enrollment_id: String
    let network_id: String
    let device_id: String
    let endpoint: String
    let public_key_fingerprint: String
    let status: String
}

struct JoinCompleteDTO: Codable, Equatable {
    let status: String
    let network_id: String?
    let user_id: String?
    let device_id: String?
    let endpoint: String?
}

struct InvitePreviewDTO: Codable, Equatable {
    let network_id: String
    let invite_id: String
    let kind: String
    let target_user_id: String
    let target_device_id: String?
    let endpoint: String
    let server_fingerprint: String
    let expires_at: String
    let expired: Bool
}

struct CreatedInviteDTO: Codable, Equatable {
    let invite_uri: String
    let invite_id: String?
    let target_device_id: String?
    let expires_at: String?
}

struct HopDiagnosticDTO: Codable, Identifiable, Equatable {
    let from: String
    let to: String
    let control_result: String?
    let control_rtt_ms: Double?
    let udp_result: String
    let udp_rtt_ms: Double?
    let udp_reason: String?
    let udp_detail: String?

    var id: String { "\(from)->\(to)" }
}

struct RouteCheckReportDTO: Codable, Equatable {
    let route_id: String
    let route_name: String
    let revision: UInt64
    let relays: [String]?
    let exit_id: String
    let hops: [HopDiagnosticDTO]?
    let awg_result: String
    let awg_detail: String?
}

struct UpdateStatusDTO: Codable, Equatable {
    let supported: Bool
    let current_version: String
    let default_source_url: String
    let source_url: String
    let is_custom_source: Bool
    let available: Bool
    let postponed: Bool
    let show_banner: Bool
    let latest_version: String?
    let filename: String?
    let download_url: String?
    let release_page_url: String?
    let sha256: String?
    let size_bytes: Int64?
    let notes: String?
    let published_at: String?
    let last_checked_at: String?
    let last_error: String?
}

struct DesktopStateDTO: Codable, Equatable {
    let os: String
    let version: String?
    let update: UpdateStatusDTO?
    let service_mode: String
    let ipc_endpoint: String
    let pid: Int
    let config_dir: String
    let can_system_vpn: Bool
    let system_vpn_hint: String?
    let enrolled: Bool
    let pending_enrollment: JoinSubmitDTO?

    let network_id: String?
    let user_id: String?
    let device_id: String?
    let role: String?
    let is_owner: Bool
    let can_edit_routes: Bool
    let control_endpoint: String?
    let control_state: String
    let control_last_error: String?
    let config_revision: UInt64?

    let primary_system_route_id: String?
    let system_vpn_route_id: String?
    let kill_switch_active: Bool?
    let traffic_blocked: Bool?
    let human_summary: String?
    let routes: [DesktopRouteDTO]?
    let nodes: [NodeDTO]?
    let observations: [ObservationDTO]?
    let own_devices: [DeviceDTO]?
    let owner: OwnerManagementDTO?
}

private struct IPCErrorEnvelope: Decodable {
    let error: String?
}

enum WireTireIPCError: LocalizedError {
    case socketUnavailable(String)
    case httpError(Int, String)
    case malformedResponse

    var errorDescription: String? {
        switch self {
        case .socketUnavailable(let msg):
            return msg
        case .httpError(_, let msg):
            return msg
        case .malformedResponse:
            return "Некорректный ответ локальной службы WireTire"
        }
    }
}

// MARK: - Direct POSIX AF_UNIX HTTP/1.1 JSON Client (Zero WebView / Zero TCP Loopback Bridge)

final class UnixSocketClient: @unchecked Sendable {
    private let explicitSocket: String?
    private var spawnedDaemon: Process?
    private let lock = NSLock()

    init(explicitSocket: String? = nil) {
        self.explicitSocket = explicitSocket
    }

    deinit {
        lock.lock()
        let proc = spawnedDaemon
        lock.unlock()
        if let proc, proc.isRunning {
            proc.terminate()
        }
    }

    static func defaultUserConfigDir() -> String {
        if let envDir = ProcessInfo.processInfo.environment["WIRETIRE_CONFIG_DIR"], !envDir.isEmpty {
            return envDir
        }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        for existing in ["\(home)/.config/wiretire/default", "\(home)/.wiretire/default"] {
            if FileManager.default.fileExists(atPath: "\(existing)/profile.json") {
                return existing
            }
        }
        return "\(home)/Library/Application Support/WireTire/default"
    }

    static func candidateUserSockets() -> [String] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        var dirs: [String] = []
        if let envDir = ProcessInfo.processInfo.environment["WIRETIRE_CONFIG_DIR"], !envDir.isEmpty {
            dirs.append(envDir)
        }
        dirs.append(contentsOf: [
            "\(home)/.config/wiretire/default",
            "\(home)/.wiretire/default",
            "\(home)/Library/Application Support/WireTire/default",
        ])
        return dirs.map { userSocketPath(configDir: $0) }
    }

    static func userSocketPath(configDir: String) -> String {
        let direct = "\(configDir)/daemon.sock"
        if direct.utf8.count <= 95 {
            return direct
        }
        let absPath = URL(fileURLWithPath: configDir).standardizedFileURL.path
        let digest = SHA256.hash(data: Data(absPath.utf8))
        let hexPrefix = digest.prefix(8).map { String(format: "%02x", $0) }.joined()
        return "/tmp/wt-ipc-\(hexPrefix).sock"
    }

    func resolveActiveSocketPath() -> String {
        if let explicitSocket, !explicitSocket.isEmpty {
            return explicitSocket
        }
        if let env = ProcessInfo.processInfo.environment["WIRETIRE_IPC_ADDR"], !env.isEmpty {
            return env
        }
        let sysSock = "/var/run/wiretire/daemon.sock"
        if canConnectSocket(sysSock) {
            return sysSock
        }
        for sock in Self.candidateUserSockets() where canConnectSocket(sock) {
            return sock
        }
        let preferred = Self.userSocketPath(configDir: Self.defaultUserConfigDir())
        if ensureLocalUserDaemon(expectedSocket: preferred) {
            return preferred
        }
        for sock in Self.candidateUserSockets() where canConnectSocket(sock) {
            return sock
        }
        return preferred
    }

    private func canConnectSocket(_ path: String) -> Bool {
        guard FileManager.default.fileExists(atPath: path) else { return false }
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        let utf8 = Array(path.utf8CString)
        guard utf8.count <= maxLen else { return false }
        withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { dst in
                for i in 0..<utf8.count { dst[i] = utf8[i] }
            }
        }
        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, addrLen)
            }
        }
        return rc == 0
    }

    private var ensuredPersistentService = false

    private func findBundledWiretireBinary() -> String? {
        let exeURL = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
        let siblingWiretire = exeURL.deletingLastPathComponent().appendingPathComponent("wiretire")
        if FileManager.default.isExecutableFile(atPath: siblingWiretire.path) {
            return siblingWiretire.path
        }
        if FileManager.default.isExecutableFile(atPath: "/usr/local/bin/wiretire") {
            return "/usr/local/bin/wiretire"
        }
        return nil
    }

    /// Ensures a persistent launchd service is registered in macOS (uses existing system LaunchDaemon if active,
    /// otherwise registers & starts the user LaunchAgent `~/Library/LaunchAgents/io.wiretire.agent.plist`).
    func ensurePersistentServiceInstalledIfNeeded() {
        guard explicitSocket == nil else { return }
        lock.lock()
        if ensuredPersistentService {
            lock.unlock()
            return
        }
        ensuredPersistentService = true
        lock.unlock()

        guard let bin = findBundledWiretireBinary() else { return }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: bin)
        proc.arguments = ["service", "ensure"]
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        try? proc.run()
        proc.waitUntilExit()
    }

    private func ensureLocalUserDaemon(expectedSocket: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }

        if canConnectSocket(expectedSocket) {
            return true
        }
        guard let bin = findBundledWiretireBinary() else { return false }

        // First register & start persistent OS service via `wiretire service ensure`
        let ensureProc = Process()
        ensureProc.executableURL = URL(fileURLWithPath: bin)
        ensureProc.arguments = ["service", "ensure"]
        ensureProc.standardOutput = FileHandle.nullDevice
        ensureProc.standardError = FileHandle.nullDevice
        if (try? ensureProc.run()) != nil {
            ensureProc.waitUntilExit()
            ensuredPersistentService = true
            for _ in 0..<15 {
                if canConnectSocket(expectedSocket) { return true }
                usleep(100_000)
            }
        }

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: bin)
        proc.arguments = ["daemon", "--mode", "user"]
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            self.spawnedDaemon = proc
        } catch {
            return false
        }

        for _ in 0..<25 {
            if canConnectSocket(expectedSocket) {
                return true
            }
            usleep(100_000)
        }
        return canConnectSocket(expectedSocket)
    }

    func requestData(method: String, path: String, body: [String: Any]? = nil, timeoutSec: Int = 20) async throws -> Data {
        try await Task.detached(priority: .userInitiated) { [self] in
            let sockPath = self.resolveActiveSocketPath()
            let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else {
                throw WireTireIPCError.socketUnavailable("Не удалось создать Unix-сокет")
            }
            defer { Darwin.close(fd) }

            var tv = timeval(tv_sec: timeoutSec, tv_usec: 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            var noSigPipe: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

            var addr = sockaddr_un()
            addr.sun_family = sa_family_t(AF_UNIX)
            let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
            let utf8 = Array(sockPath.utf8CString)
            guard utf8.count <= maxLen else {
                throw WireTireIPCError.socketUnavailable("Слишком длинный путь Unix-сокета: \(sockPath)")
            }
            withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
                ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { dst in
                    for i in 0..<utf8.count { dst[i] = utf8[i] }
                }
            }

            let addrLen = socklen_t(MemoryLayout<sockaddr_un>.size)
            let rc = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, addrLen)
                }
            }
            guard rc == 0 else {
                throw WireTireIPCError.socketUnavailable("Служба WireTire не отвечает (\(sockPath))")
            }

            let bodyData: Data
            if let body {
                bodyData = try JSONSerialization.data(withJSONObject: body, options: [])
            } else {
                bodyData = Data()
            }

            var header = "\(method) \(path) HTTP/1.1\r\nHost: ipc\r\nConnection: close\r\n"
            if body != nil {
                header += "Content-Type: application/json\r\nContent-Length: \(bodyData.count)\r\n"
            }
            header += "\r\n"

            var packet = Data(header.utf8)
            packet.append(bodyData)

            try packet.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return }
                var sent = 0
                while sent < rawBuf.count {
                    let n = Darwin.write(fd, base.advanced(by: sent), rawBuf.count - sent)
                    if n <= 0 {
                        throw WireTireIPCError.socketUnavailable("Ошибка отправки команды в Unix-сокет")
                    }
                    sent += n
                }
            }

            var response = Data()
            var chunk = [UInt8](repeating: 0, count: 16384)
            while true {
                let n = Darwin.read(fd, &chunk, chunk.count)
                if n > 0 {
                    response.append(chunk, count: n)
                } else {
                    break
                }
            }

            guard let sepRange = response.range(of: Data("\r\n\r\n".utf8)) else {
                throw WireTireIPCError.malformedResponse
            }
            let headerData = response.subdata(in: 0..<sepRange.lowerBound)
            let rawPayload = response.subdata(in: sepRange.upperBound..<response.count)
            guard let headerStr = String(data: headerData, encoding: .utf8),
                  let statusLine = headerStr.split(separator: "\r\n").first else {
                throw WireTireIPCError.malformedResponse
            }
            let parts = statusLine.split(separator: " ")
            let statusCode = parts.count >= 2 ? (Int(parts[1]) ?? 500) : 500

            let payload: Data
            if headerStr.lowercased().contains("transfer-encoding: chunked") {
                payload = Self.decodeChunked(rawPayload)
            } else {
                payload = rawPayload
            }

            if statusCode >= 400 {
                if let env = try? JSONDecoder().decode(IPCErrorEnvelope.self, from: payload),
                   let msg = env.error, !msg.isEmpty {
                    throw WireTireIPCError.httpError(statusCode, msg)
                }
                let rawText = String(data: payload, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "HTTP \(statusCode)"
                throw WireTireIPCError.httpError(statusCode, rawText)
            }
            return payload
        }.value
    }

    func requestDecodable<T: Decodable>(_ type: T.Type, method: String, path: String, body: [String: Any]? = nil) async throws -> T {
        let data = try await requestData(method: method, path: path, body: body)
        return try JSONDecoder().decode(T.self, from: data)
    }

    private static func decodeChunked(_ data: Data) -> Data {
        var out = Data()
        var idx = 0
        let crlf = Data("\r\n".utf8)
        while idx < data.count {
            guard let lineEnd = data.range(of: crlf, options: [], in: idx..<data.count) else { break }
            guard let sizeHex = String(data: data.subdata(in: idx..<lineEnd.lowerBound), encoding: .utf8)?
                .split(separator: ";").first?.trimmingCharacters(in: .whitespaces),
                  let chunkLen = Int(sizeHex, radix: 16) else { break }
            if chunkLen == 0 { break }
            let chunkStart = lineEnd.upperBound
            let chunkEnd = min(data.count, chunkStart + chunkLen)
            out.append(data.subdata(in: chunkStart..<chunkEnd))
            idx = min(data.count, chunkEnd + 2)
        }
        return out
    }
}
