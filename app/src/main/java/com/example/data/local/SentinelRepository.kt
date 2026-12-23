package com.example.data.local

import com.example.data.remote.ThreatFeedApi
import com.example.security.ChainVerificationReport
import com.example.security.CryptoEngine
import com.example.security.HashAlgorithm
import kotlinx.coroutines.flow.Flow

data class FeedSyncOutcome(
    val kevSynced: Int,
    val c2Synced: Int,
    val kevError: String?,
    val c2Error: String?,
    val catalogVersion: String?,
    val syncedAt: Long,
)

class SentinelRepository(
    private val dao: SentinelDao,
    private val api: ThreatFeedApi = ThreatFeedApi(),
) {
    val threats: Flow<List<ThreatEntity>> = dao.observeThreats()
    val kevCount: Flow<Int> = dao.observeKevCount()
    val c2Count: Flow<Int> = dao.observeC2Count()
    val alerts: Flow<List<BreachAlertEntity>> = dao.observeAlerts()
    val auditLogs: Flow<List<AuditLogEntity>> = dao.observeAuditLogs()
    val recentTraffic: Flow<List<TrafficPointEntity>> = dao.observeRecentTraffic()

    suspend fun syncLiveThreatFeeds(): FeedSyncOutcome {
        val payload = api.fetchAllFeeds()
        val now = payload.fetchedAt

        if (payload.kevItems.isNotEmpty()) {
            val entities = payload.kevItems.map { dto ->
                val rawRecord = "${dto.cveId}|${dto.vendorProject}|${dto.product}|${dto.dateAdded}|${dto.shortDescription}"
                val isRansomware = dto.knownRansomwareCampaignUse.equals("Known", ignoreCase = true)
                ThreatEntity(
                    id = "KEV_${dto.cveId}",
                    source = "CISA_KEV",
                    indicator = dto.cveId,
                    title = dto.vulnerabilityName.ifBlank { "${dto.vendorProject} ${dto.product} Vulnerability" },
                    vendorOrFamily = dto.vendorProject,
                    productOrCountry = dto.product,
                    description = dto.shortDescription.ifBlank { "Actively exploited vulnerability listed in CISA KEV catalog." },
                    requiredAction = dto.requiredAction.ifBlank { "Apply vendor updates per CISA BOD 22-01." },
                    dateAdded = dto.dateAdded,
                    dueDate = dto.dueDate,
                    severity = if (isRansomware) "CRITICAL" else "HIGH",
                    knownRansomware = isRansomware,
                    cwes = dto.cwes.joinToString(", "),
                    sha256Fingerprint = CryptoEngine.hashText(rawRecord, HashAlgorithm.SHA_256),
                    fetchedAt = now,
                )
            }
            dao.clearThreatsBySource("CISA_KEV")
            dao.upsertThreats(entities)
        }

        if (payload.c2Items.isNotEmpty()) {
            val entities = payload.c2Items.map { dto ->
                val indicator = if (dto.port > 0) "${dto.ipAddress}:${dto.port}" else dto.ipAddress
                val rawRecord = "${indicator}|${dto.malware}|${dto.country}|${dto.firstSeen}|${dto.asName}"
                ThreatEntity(
                    id = "C2_${dto.ipAddress}_${dto.port}",
                    source = "FEODO_C2",
                    indicator = indicator,
                    title = "${dto.malware} Botnet C2 Server",
                    vendorOrFamily = dto.malware,
                    productOrCountry = listOfNotNull(dto.country, dto.asName).joinToString(" • ").ifBlank { "Unknown ASN" },
                    description = "Active botnet command-and-control indicator reported by Abuse.ch Feodo Tracker. Status: ${dto.status}. Hostname: ${dto.hostname ?: "none"}. First seen: ${dto.firstSeen}.",
                    requiredAction = "Block outbound TCP/UDP traffic to $indicator on firewalls and DNS resolvers. Inspect endpoints for ${dto.malware} indicators.",
                    dateAdded = (dto.lastOnline ?: dto.firstSeen).take(10),
                    dueDate = "IMMEDIATE",
                    severity = if (dto.status.equals("online", ignoreCase = true)) "CRITICAL" else "HIGH",
                    knownRansomware = dto.malware.contains("QakBot", true) || dto.malware.contains("Emotet", true) || dto.malware.contains("Pikabot", true),
                    cwes = "C2-BEACON",
                    sha256Fingerprint = CryptoEngine.hashText(rawRecord, HashAlgorithm.SHA_256),
                    fetchedAt = now,
                )
            }
            dao.clearThreatsBySource("FEODO_C2")
            dao.upsertThreats(entities)
        }

        val summary = "KEV=${payload.kevItems.size} (${payload.kevError ?: "OK"}), C2=${payload.c2Items.size} (${payload.c2Error ?: "OK"})"
        val status = when {
            payload.kevItems.isNotEmpty() || payload.c2Items.isNotEmpty() -> "OK"
            else -> "WARNING"
        }
        appendAuditLog(
            operation = "FEED-SYNC",
            summary = summary,
            digestPreview = CryptoEngine.hashText(summary + now).take(16),
            status = status,
        )

        return FeedSyncOutcome(
            kevSynced = payload.kevItems.size,
            c2Synced = payload.c2Items.size,
            kevError = payload.kevError,
            c2Error = payload.c2Error,
            catalogVersion = payload.kevCatalogVersion,
            syncedAt = now,
        )
    }

    suspend fun getAllThreatsSnapshot(): List<ThreatEntity> = dao.getAllThreatsSnapshot()

    suspend fun appendBreachAlert(
        severity: String,
        category: String,
        title: String,
        details: String,
        indicator: String,
    ): BreachAlertEntity {
        val last = dao.getLastAlert()
        val prevHash = last?.entryHash ?: CryptoEngine.GENESIS_HASH
        val timestamp = System.currentTimeMillis()
        val entryHash = CryptoEngine.computeChainHash(
            prevHash,
            timestamp.toString(),
            severity,
            category,
            title,
            details,
            indicator,
        )
        val alert = BreachAlertEntity(
            timestamp = timestamp,
            severity = severity,
            category = category,
            title = title,
            details = details,
            indicator = indicator,
            resolved = false,
            prevHash = prevHash,
            entryHash = entryHash,
        )
        val id = dao.insertAlert(alert)
        return alert.copy(id = id)
    }

    suspend fun verifyAlertChain(): ChainVerificationReport {
        val ordered = dao.getAllAlertsOrderedAsc()
        val tuples = ordered.map { alert ->
            Triple(
                alert.prevHash,
                alert.entryHash,
                arrayOf(
                    alert.timestamp.toString(),
                    alert.severity,
                    alert.category,
                    alert.title,
                    alert.details,
                    alert.indicator,
                ),
            )
        }
        return CryptoEngine.verifyChain(tuples)
    }

    suspend fun setAlertResolved(id: Long, resolved: Boolean) {
        dao.updateAlertResolved(id, resolved)
    }

    suspend fun deleteAlert(id: Long) {
        dao.deleteAlertById(id)
    }

    suspend fun clearAlerts() {
        dao.clearAllAlerts()
    }

    suspend fun appendAuditLog(
        operation: String,
        summary: String,
        digestPreview: String,
        status: String,
    ): AuditLogEntity {
        val last = dao.getLastAuditLog()
        val prevHash = last?.entryHash ?: CryptoEngine.GENESIS_HASH
        val timestamp = System.currentTimeMillis()
        val entryHash = CryptoEngine.computeChainHash(
            prevHash,
            timestamp.toString(),
            operation,
            summary,
            digestPreview,
            status,
        )
        val log = AuditLogEntity(
            timestamp = timestamp,
            operation = operation,
            summary = summary,
            digestPreview = digestPreview,
            status = status,
            prevHash = prevHash,
            entryHash = entryHash,
        )
        val id = dao.insertAuditLog(log)
        return log.copy(id = id)
    }

    suspend fun verifyAuditChain(): ChainVerificationReport {
        val ordered = dao.getAllAuditLogsOrderedAsc()
        val tuples = ordered.map { log ->
            Triple(
                log.prevHash,
                log.entryHash,
                arrayOf(
                    log.timestamp.toString(),
                    log.operation,
                    log.summary,
                    log.digestPreview,
                    log.status,
                ),
            )
        }
        return CryptoEngine.verifyChain(tuples)
    }

    suspend fun clearAuditLogs() {
        dao.clearAllAuditLogs()
    }

    suspend fun recordTrafficSample(rxKbps: Float, txKbps: Float, transport: String) {
        dao.insertTrafficPoint(
            TrafficPointEntity(
                timestamp = System.currentTimeMillis(),
                rxKbps = rxKbps,
                txKbps = txKbps,
                transport = transport,
            ),
        )
        dao.pruneTrafficPoints()
    }
}
