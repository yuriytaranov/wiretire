package com.wiretire.android.bridge

import org.json.JSONArray
import org.json.JSONObject

data class InvitePreview(
    val networkId: String,
    val inviteId: String,
    val kind: String,
    val targetUserId: String,
    val endpoint: String,
    val serverFingerprint: String,
    val expiresAt: String,
    val expired: Boolean,
    val endpoints: List<String> = emptyList(),
    val targetDeviceId: String = ""
)

data class JoinSubmitResult(
    val enrollmentId: String,
    val networkId: String,
    val deviceId: String,
    val endpoint: String,
    val publicKeyFingerprint: String,
    val status: String
)

data class JoinCompleteResult(
    val status: String,
    val networkId: String,
    val userId: String,
    val deviceId: String,
    val endpoint: String
)

data class NodeItem(
    val nodeId: String,
    val label: String,
    val endpoints: List<String>,
    val enabled: Boolean,
    val raftVoter: Boolean,
    val canRelay: Boolean,
    val canExit: Boolean,
    val canController: Boolean,
    val exitTunnelCidr: String,
    val exitDns: String,
    val entryUnreachable: Boolean = false
)

data class RouteRevisionItem(
    val revision: Long,
    val relays: List<String>,
    val exitId: String,
    val state: String
)

data class RouteItem(
    val routeId: String,
    val name: String,
    val ownerId: String,
    val activeRevision: Long,
    val latestRevision: Long,
    val revisions: List<RouteRevisionItem>
) {
    fun activeOrLatest(): RouteRevisionItem? {
        return revisions.firstOrNull { it.revision == activeRevision }
            ?: revisions.firstOrNull { it.revision == latestRevision }
            ?: revisions.lastOrNull()
    }

    fun chainSummary(revNum: Long = 0L): String {
        val rv = if (revNum > 0) revisions.firstOrNull { it.revision == revNum } else activeOrLatest()
        if (rv == null) return "—"
        val parts = rv.relays + rv.exitId
        return parts.joinToString(" → ")
    }
}

data class ObservationItem(
    val source: String,
    val destination: String,
    val channel: String,
    val targetEndpoint: String,
    val result: String,
    val reason: String,
    val rttMs: Double,
    val ageSec: Long,
    val unidirectionalConfirmed: Boolean,
    val detail: String
)

data class DeviceItem(
    val deviceId: String,
    val userId: String,
    val state: String,
    val publicIdentity: String,
    val expiresAt: String
)

data class UserItem(
    val userId: String,
    val role: String,
    val enabled: Boolean = true
)

data class GrantItem(
    val principalId: String,
    val routeId: String,
    val permissions: List<String> = listOf("use"),
    val expiresAt: String = ""
)

data class PendingEnrollmentItem(
    val enrollmentId: String,
    val kind: String,
    val targetUserId: String,
    val applicantId: String,
    val publicKeyFingerprint: String,
    val status: String
)

data class TunnelSnapshot(
    val state: String = "off",
    val routeId: String = "",
    val routeName: String = "",
    val pinnedRevision: Long = 0,
    val entryEndpoint: String = "",
    val tunnelAddress: String = "",
    val dnsServer: String = "",
    val exitId: String = "",
    val validUntil: String = "",
    val lastError: String = "",
    val lastErrorCode: String = "",
    val observedAt: String = ""
)

data class CoreStateSnapshot(
    val enrolled: Boolean = false,
    val pendingEnrollment: JoinSubmitResult? = null,
    val hasLocalCa: Boolean = false,
    val networkId: String = "",
    val userId: String = "",
    val role: String = "",
    val deviceId: String = "",
    val endpoint: String = "",
    val allowedEntries: List<String> = emptyList(),
    val controlState: String = "unknown",
    val controlLastError: String = "",
    val controlObservedAt: String = "",
    val configRevision: Long = 0,
    val hasQuorum: Boolean = false,
    val leaderId: String = "",
    val tunnel: TunnelSnapshot = TunnelSnapshot(),
    val nodes: List<NodeItem> = emptyList(),
    val routes: List<RouteItem> = emptyList(),
    val observations: List<ObservationItem> = emptyList(),
    val devices: List<DeviceItem> = emptyList(),
    val users: List<UserItem> = emptyList(),
    val grants: List<GrantItem> = emptyList(),
    val pendingEnrollments: List<PendingEnrollmentItem> = emptyList(),
    val recentLogs: List<String> = emptyList()
)

data class PreparedTunnel(
    val routeId: String,
    val routeName: String,
    val revision: Long,
    val entryEndpoint: String,
    val exitId: String,
    val exitPublicKey: String,
    val tunnelAddress: String,
    val dnsServer: String,
    val mtu: Int,
    val validUntilUnixNs: Long,
    val validUntil: String
)

data class HopCheckItem(
    val from: String,
    val to: String,
    val controlResult: String,
    val controlRttMs: Double,
    val controlDetail: String,
    val udpResult: String,
    val udpEndpoint: String,
    val udpRttMs: Double,
    val udpUniConfirmed: Boolean,
    val udpReason: String,
    val udpDetail: String
)

data class RouteCheckResult(
    val routeId: String,
    val routeName: String,
    val revision: Long,
    val relays: List<String>,
    val exitId: String,
    val hops: List<HopCheckItem>,
    val allOk: Boolean,
    val failedHop: String
)

internal fun JSONArray?.toStringList(): List<String> {
    if (this == null) return emptyList()
    val out = ArrayList<String>(length())
    for (i in 0 until length()) {
        out.add(optString(i, ""))
    }
    return out
}

internal fun parseInvitePreview(o: JSONObject) = InvitePreview(
    networkId = o.optString("network_id"),
    inviteId = o.optString("invite_id"),
    kind = o.optString("kind"),
    targetUserId = o.optString("target_user_id"),
    endpoint = o.optString("endpoint"),
    serverFingerprint = o.optString("server_fingerprint"),
    expiresAt = o.optString("expires_at"),
    expired = o.optBoolean("expired", false),
    endpoints = o.optJSONArray("endpoints").toStringList(),
    targetDeviceId = o.optString("target_device_id")
)

internal fun parseJoinSubmit(o: JSONObject) = JoinSubmitResult(
    enrollmentId = o.optString("enrollment_id"),
    networkId = o.optString("network_id"),
    deviceId = o.optString("device_id"),
    endpoint = o.optString("endpoint"),
    publicKeyFingerprint = o.optString("public_key_fingerprint"),
    status = o.optString("status")
)

internal fun parseJoinComplete(o: JSONObject) = JoinCompleteResult(
    status = o.optString("status"),
    networkId = o.optString("network_id"),
    userId = o.optString("user_id"),
    deviceId = o.optString("device_id"),
    endpoint = o.optString("endpoint")
)

internal fun parseTunnelSnapshot(o: JSONObject?): TunnelSnapshot {
    if (o == null) return TunnelSnapshot()
    return TunnelSnapshot(
        state = o.optString("state", "off"),
        routeId = o.optString("route_id"),
        routeName = o.optString("route_name"),
        pinnedRevision = o.optLong("pinned_revision", 0),
        entryEndpoint = o.optString("entry_endpoint"),
        tunnelAddress = o.optString("tunnel_address"),
        dnsServer = o.optString("dns_server"),
        exitId = o.optString("exit_id"),
        validUntil = o.optString("valid_until"),
        lastError = o.optString("last_error"),
        lastErrorCode = o.optString("last_error_code"),
        observedAt = o.optString("observed_at")
    )
}

internal fun parseStateSnapshot(o: JSONObject): CoreStateSnapshot {
    val nodes = mutableListOf<NodeItem>()
    val na = o.optJSONArray("nodes")
    if (na != null) {
        for (i in 0 until na.length()) {
            val n = na.getJSONObject(i)
            nodes += NodeItem(
                nodeId = n.optString("node_id"),
                label = n.optString("label"),
                endpoints = n.optJSONArray("endpoints").toStringList(),
                enabled = n.optBoolean("enabled", true),
                raftVoter = n.optBoolean("raft_voter", false),
                canRelay = n.optBoolean("can_relay", true),
                canExit = n.optBoolean("can_exit", false),
                canController = n.optBoolean("can_controller", true),
                exitTunnelCidr = n.optString("exit_tunnel_cidr"),
                exitDns = n.optString("exit_dns"),
                entryUnreachable = n.optBoolean("entry_unreachable", false)
            )
        }
    }

    val routes = mutableListOf<RouteItem>()
    val ra = o.optJSONArray("routes")
    if (ra != null) {
        for (i in 0 until ra.length()) {
            val r = ra.getJSONObject(i)
            val revs = mutableListOf<RouteRevisionItem>()
            val rva = r.optJSONArray("revisions")
            if (rva != null) {
                for (j in 0 until rva.length()) {
                    val rv = rva.getJSONObject(j)
                    revs += RouteRevisionItem(
                        revision = rv.optLong("revision"),
                        relays = rv.optJSONArray("relays").toStringList(),
                        exitId = rv.optString("exit_id"),
                        state = rv.optString("state")
                    )
                }
            }
            routes += RouteItem(
                routeId = r.optString("route_id"),
                name = r.optString("name"),
                ownerId = r.optString("owner_id"),
                activeRevision = r.optLong("active_revision"),
                latestRevision = r.optLong("latest_revision"),
                revisions = revs
            )
        }
    }

    val obs = mutableListOf<ObservationItem>()
    val oa = o.optJSONArray("observations")
    if (oa != null) {
        for (i in 0 until oa.length()) {
            val ob = oa.getJSONObject(i)
            obs += ObservationItem(
                source = ob.optString("source"),
                destination = ob.optString("destination"),
                channel = ob.optString("channel"),
                targetEndpoint = ob.optString("target_endpoint"),
                result = ob.optString("result"),
                reason = ob.optString("reason"),
                rttMs = ob.optDouble("rtt_ms", 0.0),
                ageSec = ob.optLong("age_sec", 0),
                unidirectionalConfirmed = ob.optBoolean("unidirectional_confirmed", false),
                detail = ob.optString("detail")
            )
        }
    }

    val devices = mutableListOf<DeviceItem>()
    val da = o.optJSONArray("devices")
    if (da != null) {
        for (i in 0 until da.length()) {
            val d = da.getJSONObject(i)
            devices += DeviceItem(
                deviceId = d.optString("device_id"),
                userId = d.optString("user_id"),
                state = d.optString("state"),
                publicIdentity = d.optString("public_identity"),
                expiresAt = d.optString("expires_at")
            )
        }
    }

    val pending = mutableListOf<PendingEnrollmentItem>()
    val pa = o.optJSONArray("pending_enrollments")
    if (pa != null) {
        for (i in 0 until pa.length()) {
            val p = pa.getJSONObject(i)
            pending += PendingEnrollmentItem(
                enrollmentId = p.optString("enrollment_id"),
                kind = p.optString("kind"),
                targetUserId = p.optString("target_user_id"),
                applicantId = p.optString("applicant_id"),
                publicKeyFingerprint = p.optString("public_key_fingerprint"),
                status = p.optString("status")
            )
        }
    }

    val users = mutableListOf<UserItem>()
    val ua = o.optJSONArray("users")
    if (ua != null) {
        for (i in 0 until ua.length()) {
            val u = ua.getJSONObject(i)
            users += UserItem(
                userId = u.optString("user_id"),
                role = u.optString("role", "user"),
                enabled = u.optBoolean("enabled", true)
            )
        }
    }

    val grants = mutableListOf<GrantItem>()
    val ga = o.optJSONArray("grants")
    if (ga != null) {
        for (i in 0 until ga.length()) {
            val g = ga.getJSONObject(i)
            grants += GrantItem(
                principalId = g.optString("principal_id"),
                routeId = g.optString("route_id"),
                permissions = g.optJSONArray("permissions").toStringList(),
                expiresAt = g.optString("expires_at")
            )
        }
    }

    return CoreStateSnapshot(
        enrolled = o.optBoolean("enrolled", false),
        pendingEnrollment = o.optJSONObject("pending_enrollment")?.let { parseJoinSubmit(it) },
        hasLocalCa = o.optBoolean("has_local_ca", false),
        networkId = o.optString("network_id"),
        userId = o.optString("user_id"),
        role = o.optString("role"),
        deviceId = o.optString("device_id"),
        endpoint = o.optString("endpoint"),
        allowedEntries = o.optJSONArray("allowed_entries").toStringList(),
        controlState = o.optString("control_state", "unknown"),
        controlLastError = o.optString("control_last_error"),
        controlObservedAt = o.optString("control_observed_at"),
        configRevision = o.optLong("config_revision", 0),
        hasQuorum = o.optBoolean("has_quorum", false),
        leaderId = o.optString("leader_id"),
        tunnel = parseTunnelSnapshot(o.optJSONObject("tunnel")),
        nodes = nodes,
        routes = routes,
        observations = obs,
        devices = devices,
        users = users,
        grants = grants,
        pendingEnrollments = pending,
        recentLogs = o.optJSONArray("recent_logs").toStringList()
    )
}

internal fun parsePreparedTunnel(o: JSONObject) = PreparedTunnel(
    routeId = o.optString("route_id"),
    routeName = o.optString("route_name"),
    revision = o.optLong("revision"),
    entryEndpoint = o.optString("entry_endpoint"),
    exitId = o.optString("exit_id"),
    exitPublicKey = o.optString("exit_public_key"),
    tunnelAddress = o.optString("tunnel_address"),
    dnsServer = o.optString("dns_server"),
    mtu = o.optInt("mtu", 1280),
    validUntilUnixNs = o.optLong("valid_until_unix_ns"),
    validUntil = o.optString("valid_until")
)

internal fun parseRouteCheck(o: JSONObject): RouteCheckResult {
    val hops = mutableListOf<HopCheckItem>()
    val ha = o.optJSONArray("hops")
    if (ha != null) {
        for (i in 0 until ha.length()) {
            val h = ha.getJSONObject(i)
            hops += HopCheckItem(
                from = h.optString("from"),
                to = h.optString("to"),
                controlResult = h.optString("control_result"),
                controlRttMs = h.optDouble("control_rtt_ms", 0.0),
                controlDetail = h.optString("control_detail"),
                udpResult = h.optString("udp_result"),
                udpEndpoint = h.optString("udp_endpoint"),
                udpRttMs = h.optDouble("udp_rtt_ms", 0.0),
                udpUniConfirmed = h.optBoolean("udp_uni_confirmed", false),
                udpReason = h.optString("udp_reason"),
                udpDetail = h.optString("udp_detail")
            )
        }
    }
    return RouteCheckResult(
        routeId = o.optString("route_id"),
        routeName = o.optString("route_name"),
        revision = o.optLong("revision"),
        relays = o.optJSONArray("relays").toStringList(),
        exitId = o.optString("exit_id"),
        hops = hops,
        allOk = o.optBoolean("all_ok", false),
        failedHop = o.optString("failed_hop")
    )
}
