package com.example.ui

import android.app.Application
import android.net.Uri
import android.provider.OpenableColumns
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.local.AuditLogEntity
import com.example.data.local.BreachAlertEntity
import com.example.data.local.SentinelDatabase
import com.example.data.local.SentinelRepository
import com.example.data.local.ThreatEntity
import com.example.security.BreachNotifier
import com.example.security.ChainVerificationReport
import com.example.security.CryptoEngine
import com.example.security.CryptoResult
import com.example.security.HashAlgorithm
import com.example.security.IocAnalysisResult
import com.example.security.NetworkMonitor
import com.example.security.NetworkTelemetry
import com.example.security.ThreatAnalyzer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class NavTab { OVERVIEW, THREATS, MONITOR, CRYPTO }

enum class ThreatFilter(val label: String) {
    ALL("All"),
    CISA_KEV("CISA KEV"),
    RANSOMWARE("Ransomware"),
    FEODO_C2("C2 Botnets"),
}

enum class AlertFilter(val label: String) {
    ALL("All"),
    UNRESOLVED("Active"),
    CRITICAL("Critical"),
    RESOLVED("Resolved"),
}

enum class CryptoTool(val label: String) {
    HASH("Hash"),
    CIPHER("AES-GCM"),
    AUDIT("Audit Log"),
}

data class SyncStatus(
    val isSyncing: Boolean = false,
    val label: String = "Idle",
    val lastSyncedAt: Long? = null,
    val catalogVersion: String? = null,
    val detail: String? = null,
    val isLiveOk: Boolean = false,
)

data class TrafficSample(
    val rxKbps: Float,
    val txKbps: Float,
    val timestamp: Long,
)

data class CryptoLabState(
    val activeTool: CryptoTool = CryptoTool.HASH,
    val hashAlgorithm: HashAlgorithm = HashAlgorithm.SHA_256,
    val hashInput: String = "",
    val hashOutput: String = "",
    val hashedFileName: String? = null,
    val isHashingFile: Boolean = false,
    val verifyExpectedHash: String = "",
    val verifyMatch: Boolean? = null,
    val hmacKey: String = "",
    val hmacOutput: String = "",
    val useKeystore: Boolean = false,
    val cipherInput: String = "",
    val cipherPassphrase: String = "",
    val cipherOutput: String = "",
    val cipherError: String? = null,
    val cipherModeEncrypt: Boolean = true,
)

data class PostureBreakdown(
    val score: Int,
    val grade: String,
    val summary: String,
)

class SentinelViewModel(application: Application) : AndroidViewModel(application) {
    private val dao = SentinelDatabase.getInstance(application).sentinelDao()
    private val repository = SentinelRepository(dao)
    private val networkMonitor = NetworkMonitor(application)
    private val notifier = BreachNotifier(application)

    private val _darkTheme = MutableStateFlow(true)
    val darkTheme: StateFlow<Boolean> = _darkTheme.asStateFlow()

    private val _activeTab = MutableStateFlow(NavTab.OVERVIEW)
    val activeTab: StateFlow<NavTab> = _activeTab.asStateFlow()

    private val _selectedThreat = MutableStateFlow<ThreatEntity?>(null)
    val selectedThreat: StateFlow<ThreatEntity?> = _selectedThreat.asStateFlow()

    private val _syncStatus = MutableStateFlow(SyncStatus())
    val syncStatus: StateFlow<SyncStatus> = _syncStatus.asStateFlow()

    private val _threatQuery = MutableStateFlow("")
    val threatQuery: StateFlow<String> = _threatQuery.asStateFlow()

    private val _threatFilter = MutableStateFlow(ThreatFilter.ALL)
    val threatFilter: StateFlow<ThreatFilter> = _threatFilter.asStateFlow()

    private val _alertFilter = MutableStateFlow(AlertFilter.ALL)
    val alertFilter: StateFlow<AlertFilter> = _alertFilter.asStateFlow()

    private val _iocInput = MutableStateFlow("")
    val iocInput: StateFlow<String> = _iocInput.asStateFlow()

    private val _iocResult = MutableStateFlow<IocAnalysisResult?>(null)
    val iocResult: StateFlow<IocAnalysisResult?> = _iocResult.asStateFlow()

    private val _telemetry = MutableStateFlow(networkMonitor.snapshot())
    val telemetry: StateFlow<NetworkTelemetry> = _telemetry.asStateFlow()

    private val _trafficSeries = MutableStateFlow<List<TrafficSample>>(emptyList())
    val trafficSeries: StateFlow<List<TrafficSample>> = _trafficSeries.asStateFlow()

    private val _peakRxKbps = MutableStateFlow(0f)
    val peakRxKbps: StateFlow<Float> = _peakRxKbps.asStateFlow()

    private val _peakTxKbps = MutableStateFlow(0f)
    val peakTxKbps: StateFlow<Float> = _peakTxKbps.asStateFlow()

    private val _monitoringActive = MutableStateFlow(true)
    val monitoringActive: StateFlow<Boolean> = _monitoringActive.asStateFlow()

    private val _spikeThresholdKbps = MutableStateFlow(1500f)
    val spikeThresholdKbps: StateFlow<Float> = _spikeThresholdKbps.asStateFlow()

    private val _alertChainReport = MutableStateFlow<ChainVerificationReport?>(null)
    val alertChainReport: StateFlow<ChainVerificationReport?> = _alertChainReport.asStateFlow()

    private val _auditChainReport = MutableStateFlow<ChainVerificationReport?>(null)
    val auditChainReport: StateFlow<ChainVerificationReport?> = _auditChainReport.asStateFlow()

    private val _notificationGranted = MutableStateFlow(notifier.hasNotificationPermission())
    val notificationGranted: StateFlow<Boolean> = _notificationGranted.asStateFlow()

    private val _cryptoState = MutableStateFlow(CryptoLabState())
    val cryptoState: StateFlow<CryptoLabState> = _cryptoState.asStateFlow()

    private val _snackbar = MutableSharedFlow<String>(extraBufferCapacity = 8)
    val snackbar: SharedFlow<String> = _snackbar.asSharedFlow()

    val threats: StateFlow<List<ThreatEntity>> = repository.threats
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val kevCount: StateFlow<Int> = repository.kevCount
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)

    val c2Count: StateFlow<Int> = repository.c2Count
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)

    val alerts: StateFlow<List<BreachAlertEntity>> = repository.alerts
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val auditLogs: StateFlow<List<AuditLogEntity>> = repository.auditLogs
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val filteredThreats: StateFlow<List<ThreatEntity>> = combine(
        threats,
        _threatQuery,
        _threatFilter,
    ) { list, query, filter ->
        val q = query.trim().lowercase()
        list.filter { item ->
            val matchesFilter = when (filter) {
                ThreatFilter.ALL -> true
                ThreatFilter.CISA_KEV -> item.source == "CISA_KEV"
                ThreatFilter.RANSOMWARE -> item.knownRansomware
                ThreatFilter.FEODO_C2 -> item.source == "FEODO_C2"
            }
            val matchesQuery = q.isEmpty() ||
                item.indicator.lowercase().contains(q) ||
                item.title.lowercase().contains(q) ||
                item.vendorOrFamily.lowercase().contains(q) ||
                item.productOrCountry.lowercase().contains(q) ||
                item.description.lowercase().contains(q)
            matchesFilter && matchesQuery
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val filteredAlerts: StateFlow<List<BreachAlertEntity>> = combine(
        alerts,
        _alertFilter,
    ) { list, filter ->
        when (filter) {
            AlertFilter.ALL -> list
            AlertFilter.UNRESOLVED -> list.filter { !it.resolved }
            AlertFilter.CRITICAL -> list.filter { it.severity == "CRITICAL" || it.severity == "HIGH" }
            AlertFilter.RESOLVED -> list.filter { it.resolved }
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val posture: StateFlow<PostureBreakdown> = combine(
        _telemetry,
        alerts,
        _syncStatus,
        _alertChainReport,
    ) { net, alertList, sync, chain ->
        var score = 100
        if (!net.connected) {
            score -= 20
        } else {
            if (!net.isValidated) score -= 18
            if (!net.isVpnActive) score -= 10
        }
        val openCritical = alertList.count { !it.resolved && it.severity == "CRITICAL" }
        val openHigh = alertList.count { !it.resolved && it.severity == "HIGH" }
        score -= (openCritical * 9).coerceAtMost(27)
        score -= (openHigh * 4).coerceAtMost(12)
        if (chain != null && !chain.valid) score -= 22
        if (sync.lastSyncedAt == null) score -= 6
        val finalScore = score.coerceIn(10, 100)
        val grade = when {
            finalScore >= 85 -> "HARDENED"
            finalScore >= 65 -> "GUARDED"
            finalScore >= 45 -> "ELEVATED"
            else -> "AT RISK"
        }
        val summary = when {
            chain != null && !chain.valid -> "Alert hash chain integrity check failed"
            openCritical > 0 -> "$openCritical critical breach alert${if (openCritical == 1) "" else "s"} open"
            !net.connected -> "Offline — monitoring cached threat intel"
            !net.isVpnActive -> "Network active; enable VPN for encrypted egress"
            else -> "Encrypted tunnel active and ledger verified"
        }
        PostureBreakdown(finalScore, grade, summary)
    }.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        PostureBreakdown(84, "GUARDED", "Initializing real-time telemetry"),
    )

    private var monitorJob: Job? = null
    private var lastSpikeAlertAt: Long = 0L
    private var samplePersistCounter = 0

    init {
        startMonitoring()
        verifyAllChains()
        syncThreatFeeds(silent = true)
    }

    fun toggleTheme() {
        _darkTheme.update { !it }
    }

    fun selectTab(tab: NavTab) {
        _activeTab.value = tab
    }

    fun openThreatDetail(threat: ThreatEntity) {
        _selectedThreat.value = threat
    }

    fun closeThreatDetail() {
        _selectedThreat.value = null
    }

    fun updateThreatQuery(value: String) {
        _threatQuery.value = value
    }

    fun selectThreatFilter(filter: ThreatFilter) {
        _threatFilter.value = filter
    }

    fun selectAlertFilter(filter: AlertFilter) {
        _alertFilter.value = filter
    }

    fun updateIocInput(value: String) {
        _iocInput.value = value
    }

    fun analyzeIoc() {
        val raw = _iocInput.value.trim()
        if (raw.isEmpty()) {
            emitMessage("Enter a URL, IPv4 address, CVE ID, domain, or hash")
            return
        }
        viewModelScope.launch {
            val cached = withContext(Dispatchers.IO) { repository.getAllThreatsSnapshot() }
            val result = ThreatAnalyzer.analyzeIndicator(raw, cached)
            _iocResult.value = result

            repository.appendAuditLog(
                operation = "IOC-SCAN",
                summary = "${result.detectedType} · ${result.verdict} (${result.riskScore}/100) · ${raw.take(48)}",
                digestPreview = result.sha256.take(16),
                status = if (result.riskScore >= 70) "WARNING" else "OK",
            )
            if (result.riskScore >= 70) {
                createAndNotifyAlert(
                    severity = if (result.riskScore >= 90) "CRITICAL" else "HIGH",
                    category = "THREAT_MATCH",
                    title = "${result.verdict} ${result.detectedType} Indicator Detected",
                    details = result.findings.firstOrNull() ?: "Heuristic analysis flagged high risk.",
                    indicator = raw.take(80),
                )
            }
            verifyAllChains()
        }
    }

    fun clearIocResult() {
        _iocResult.value = null
    }

    fun syncThreatFeeds(silent: Boolean = false) {
        if (_syncStatus.value.isSyncing) return
        viewModelScope.launch {
            _syncStatus.update { it.copy(isSyncing = true, label = "Syncing…") }
            val outcome = repository.syncLiveThreatFeeds()
            val totalSynced = outcome.kevSynced + outcome.c2Synced
            val ok = totalSynced > 0
            val label = when {
                outcome.kevSynced > 0 && outcome.c2Synced > 0 -> "Live"
                totalSynced > 0 -> "Partial"
                else -> "Offline Cache"
            }
            val detail = buildString {
                if (outcome.kevSynced > 0) append("${outcome.kevSynced} KEV")
                if (outcome.kevSynced > 0 && outcome.c2Synced > 0) append(" • ")
                if (outcome.c2Synced > 0) append("${outcome.c2Synced} C2 IPs")
                if (totalSynced == 0) append(outcome.kevError ?: outcome.c2Error ?: "Feed unreachable")
            }
            _syncStatus.value = SyncStatus(
                isSyncing = false,
                label = label,
                lastSyncedAt = if (ok) outcome.syncedAt else _syncStatus.value.lastSyncedAt,
                catalogVersion = outcome.catalogVersion ?: _syncStatus.value.catalogVersion,
                detail = detail,
                isLiveOk = ok,
            )
            verifyAllChains()
            if (!silent) {
                emitMessage(
                    if (ok) "Synced live threat intel ($detail)"
                    else "Using cached threat data ($detail)",
                )
            }
        }
    }

    fun toggleMonitoring() {
        if (_monitoringActive.value) {
            monitorJob?.cancel()
            monitorJob = null
            _monitoringActive.value = false
            emitMessage("Live traffic monitor paused")
        } else {
            startMonitoring()
            emitMessage("Live traffic monitor resumed")
        }
    }

    fun updateSpikeThreshold(kbps: Float) {
        _spikeThresholdKbps.value = kbps.coerceIn(100f, 20000f)
    }

    fun onNotificationPermissionResult(granted: Boolean) {
        _notificationGranted.value = granted
        emitMessage(
            if (granted) "Breach alert notifications enabled"
            else "Notification permission denied — alerts remain logged in-app",
        )
    }

    fun runSecurityAudit() {
        viewModelScope.launch {
            val net = networkMonitor.snapshot()
            _telemetry.value = net
            val alertReport = repository.verifyAlertChain()
            val auditReport = repository.verifyAuditChain()
            _alertChainReport.value = alertReport
            _auditChainReport.value = auditReport

            val issues = mutableListOf<String>()
            if (!net.connected) issues.add("Device is offline")
            if (net.connected && !net.isValidated) issues.add("Network path failed validation / possible captive portal")
            if (net.connected && !net.isVpnActive) issues.add("No VPN tunnel active")
            if (!alertReport.valid) issues.add("Alert hash chain tampered at entry #${alertReport.brokenAtIndex}")
            if (!auditReport.valid) issues.add("Audit hash chain tampered at entry #${auditReport.brokenAtIndex}")

            val severity = when {
                !alertReport.valid || !auditReport.valid -> "CRITICAL"
                net.connected && !net.isValidated -> "HIGH"
                issues.isNotEmpty() -> "MEDIUM"
                else -> "INFO"
            }

            val summary = if (issues.isEmpty()) {
                "All checks passed: validated transport, VPN active, hash chains intact."
            } else {
                issues.joinToString("; ")
            }

            createAndNotifyAlert(
                severity = severity,
                category = if (!alertReport.valid || !auditReport.valid) "CRYPTO_INTEGRITY" else "AUDIT",
                title = if (issues.isEmpty()) "Security Audit Passed" else "Security Audit Found ${issues.size} Item${if (issues.size == 1) "" else "s"}",
                details = summary,
                indicator = net.transport,
            )

            repository.appendAuditLog(
                operation = "VERIFY",
                summary = "Audit: alerts=${if (alertReport.valid) "OK" else "FAIL"} (${alertReport.totalEntries}), logs=${if (auditReport.valid) "OK" else "FAIL"} (${auditReport.totalEntries})",
                digestPreview = alertReport.headHash.take(16),
                status = if (issues.isEmpty()) "VERIFIED" else "WARNING",
            )
            verifyAllChains()
            emitMessage(if (issues.isEmpty()) "Security audit passed & hash chains verified" else "Audit logged ${issues.size} security finding(s)")
        }
    }

    fun escalateThreatToAlert(threat: ThreatEntity) {
        viewModelScope.launch {
            createAndNotifyAlert(
                severity = threat.severity,
                category = "THREAT_MATCH",
                title = "Escalated: ${threat.indicator}",
                details = "${threat.title} — ${threat.requiredAction}",
                indicator = threat.indicator,
            )
            verifyAllChains()
            emitMessage("Escalated ${threat.indicator} to hash-chained alert ledger")
        }
    }

    fun toggleAlertResolved(alert: BreachAlertEntity) {
        viewModelScope.launch {
            repository.setAlertResolved(alert.id, !alert.resolved)
        }
    }

    fun deleteAlert(id: Long) {
        viewModelScope.launch {
            repository.deleteAlert(id)
            verifyAllChains()
            emitMessage("Alert removed — re-verify ledger chain to confirm integrity")
        }
    }

    fun clearAllAlerts() {
        viewModelScope.launch {
            repository.clearAlerts()
            verifyAllChains()
            emitMessage("Alert ledger reset to genesis hash")
        }
    }

    fun verifyAllChains() {
        viewModelScope.launch {
            _alertChainReport.value = repository.verifyAlertChain()
            _auditChainReport.value = repository.verifyAuditChain()
        }
    }

    // ---- Crypto Lab Controls ----

    fun selectCryptoTool(tool: CryptoTool) {
        _cryptoState.update { it.copy(activeTool = tool) }
    }

    fun selectHashAlgorithm(algorithm: HashAlgorithm) {
        _cryptoState.update { state ->
            val newOut = if (state.hashInput.isNotEmpty() && state.hashedFileName == null) {
                CryptoEngine.hashText(state.hashInput, algorithm)
            } else {
                state.hashOutput
            }
            val match = if (state.verifyExpectedHash.isNotBlank() && newOut.isNotEmpty()) {
                CryptoEngine.verifyDigestConstantTime(newOut, state.verifyExpectedHash)
            } else {
                null
            }
            state.copy(hashAlgorithm = algorithm, hashOutput = newOut, verifyMatch = match)
        }
    }

    fun updateHashInput(text: String) {
        _cryptoState.update { state ->
            val out = if (text.isEmpty()) "" else CryptoEngine.hashText(text, state.hashAlgorithm)
            val match = if (state.verifyExpectedHash.isNotBlank() && out.isNotEmpty()) {
                CryptoEngine.verifyDigestConstantTime(out, state.verifyExpectedHash)
            } else {
                null
            }
            state.copy(hashInput = text, hashOutput = out, hashedFileName = null, verifyMatch = match)
        }
    }

    fun updateExpectedHash(expected: String) {
        _cryptoState.update { state ->
            val match = if (expected.isNotBlank() && state.hashOutput.isNotEmpty()) {
                CryptoEngine.verifyDigestConstantTime(state.hashOutput, expected)
            } else {
                null
            }
            state.copy(verifyExpectedHash = expected, verifyMatch = match)
        }
    }

    fun hashSelectedFile(uri: Uri) {
        val resolver = getApplication<Application>().contentResolver
        val algorithm = _cryptoState.value.hashAlgorithm
        viewModelScope.launch {
            _cryptoState.update { it.copy(isHashingFile = true) }
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val fileName = resolver.query(uri, null, null, null, null)?.use { cursor ->
                        val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (cursor.moveToFirst() && idx >= 0) cursor.getString(idx) else null
                    } ?: "selected_file"
                    val stream = resolver.openInputStream(uri)
                        ?: throw IllegalStateException("Cannot open selected document")
                    val digest = CryptoEngine.hashStream(stream, algorithm)
                    fileName to digest
                }
            }
            result.onSuccess { (name, digest) ->
                _cryptoState.update { state ->
                    val match = if (state.verifyExpectedHash.isNotBlank()) {
                        CryptoEngine.verifyDigestConstantTime(digest, state.verifyExpectedHash)
                    } else {
                        null
                    }
                    state.copy(
                        hashOutput = digest,
                        hashedFileName = name,
                        isHashingFile = false,
                        verifyMatch = match,
                    )
                }
                repository.appendAuditLog(
                    operation = algorithm.displayName,
                    summary = "Hashed file: $name",
                    digestPreview = digest.take(16),
                    status = if (algorithm.recommended) "VERIFIED" else "WARNING",
                )
                verifyAllChains()
                emitMessage("Computed ${algorithm.displayName} digest for $name")
            }.onFailure { err ->
                _cryptoState.update { it.copy(isHashingFile = false) }
                emitMessage("File hash error: ${err.message ?: "unreadable file"}")
            }
        }
    }

    fun logCurrentHash() {
        val state = _cryptoState.value
        if (state.hashOutput.isEmpty()) return
        viewModelScope.launch {
            val status = when {
                state.verifyMatch == false -> "WARNING"
                !state.hashAlgorithm.recommended -> "WARNING"
                else -> "VERIFIED"
            }
            repository.appendAuditLog(
                operation = state.hashAlgorithm.displayName,
                summary = if (state.hashedFileName != null) {
                    "File digest (${state.hashedFileName})"
                } else {
                    "Text digest (${state.hashInput.length} chars)"
                },
                digestPreview = state.hashOutput.take(16),
                status = status,
            )
            verifyAllChains()
            emitMessage("Digest recorded to hash-chained audit ledger")
        }
    }

    fun updateHmacKey(key: String) {
        _cryptoState.update { it.copy(hmacKey = key, hmacOutput = "") }
    }

    fun computeHmac() {
        val state = _cryptoState.value
        when (val res = CryptoEngine.computeHmacSha256(state.hashInput, state.hmacKey)) {
            is CryptoResult.Success -> {
                _cryptoState.update { it.copy(hmacOutput = res.value) }
                viewModelScope.launch {
                    repository.appendAuditLog(
                        operation = "HMAC",
                        summary = "HMAC-SHA256 tag generated (${state.hashInput.length} chars)",
                        digestPreview = res.value.take(16),
                        status = "VERIFIED",
                    )
                    verifyAllChains()
                }
            }
            is CryptoResult.Failure -> emitMessage(res.message)
        }
    }

    fun updateCipherInput(text: String) {
        _cryptoState.update { it.copy(cipherInput = text, cipherError = null) }
    }

    fun updateCipherPassphrase(text: String) {
        _cryptoState.update { it.copy(cipherPassphrase = text, cipherError = null) }
    }

    fun setCipherMode(encrypt: Boolean) {
        _cryptoState.update { it.copy(cipherModeEncrypt = encrypt, cipherError = null) }
    }

    fun setUseKeystore(enabled: Boolean) {
        _cryptoState.update { it.copy(useKeystore = enabled, cipherError = null) }
    }

    fun executeCipher() {
        val state = _cryptoState.value
        viewModelScope.launch {
            val result = withContext(Dispatchers.Default) {
                when {
                    state.cipherModeEncrypt && state.useKeystore ->
                        CryptoEngine.encryptWithKeystore(state.cipherInput)
                    state.cipherModeEncrypt ->
                        CryptoEngine.encryptWithPassphrase(state.cipherInput, state.cipherPassphrase)
                    state.useKeystore ->
                        CryptoEngine.decryptWithKeystore(state.cipherInput)
                    else ->
                        CryptoEngine.decryptWithPassphrase(state.cipherInput, state.cipherPassphrase)
                }
            }
            when (result) {
                is CryptoResult.Success -> {
                    _cryptoState.update { it.copy(cipherOutput = result.value, cipherError = null) }
                    val op = if (state.cipherModeEncrypt) "AES-GCM-ENC" else "AES-GCM-DEC"
                    val keyType = if (state.useKeystore) "AndroidKeyStore" else "PBKDF2-SHA256"
                    repository.appendAuditLog(
                        operation = op,
                        summary = "$op via $keyType (${state.cipherInput.length} → ${result.value.length} chars)",
                        digestPreview = CryptoEngine.hashText(result.value).take(16),
                        status = "VERIFIED",
                    )
                    verifyAllChains()
                }
                is CryptoResult.Failure -> {
                    _cryptoState.update { it.copy(cipherError = result.message, cipherOutput = "") }
                    if (!state.cipherModeEncrypt) {
                        repository.appendAuditLog(
                            operation = "AES-GCM-DEC",
                            summary = "Auth tag / decryption failure",
                            digestPreview = CryptoEngine.hashText(state.cipherInput).take(16),
                            status = "BLOCKED",
                        )
                        verifyAllChains()
                    }
                }
            }
        }
    }

    fun swapCipherOutputToDecrypt() {
        _cryptoState.update { state ->
            if (state.cipherOutput.isEmpty()) state
            else state.copy(
                cipherInput = state.cipherOutput,
                cipherOutput = "",
                cipherModeEncrypt = false,
                cipherError = null,
            )
        }
    }

    fun clearAuditLogs() {
        viewModelScope.launch {
            repository.clearAuditLogs()
            verifyAllChains()
            emitMessage("Audit ledger cleared")
        }
    }

    private fun startMonitoring() {
        monitorJob?.cancel()
        _monitoringActive.value = true
        monitorJob = viewModelScope.launch {
            networkMonitor.observeTelemetry(1500L).collect { sample ->
                _telemetry.value = sample
                if (sample.rxKbps > _peakRxKbps.value) _peakRxKbps.value = sample.rxKbps
                if (sample.txKbps > _peakTxKbps.value) _peakTxKbps.value = sample.txKbps

                _trafficSeries.update { current ->
                    (current + TrafficSample(sample.rxKbps, sample.txKbps, sample.timestamp)).takeLast(40)
                }

                samplePersistCounter++
                if (samplePersistCounter % 4 == 0) {
                    repository.recordTrafficSample(sample.rxKbps, sample.txKbps, sample.transport)
                }

                // Real anomaly spike check with 45-second cooldown
                val threshold = _spikeThresholdKbps.value
                val now = System.currentTimeMillis()
                if ((sample.rxKbps >= threshold || sample.txKbps >= threshold) && now - lastSpikeAlertAt > 45_000L) {
                    lastSpikeAlertAt = now
                    val peak = maxOf(sample.rxKbps, sample.txKbps)
                    val direction = if (sample.rxKbps >= sample.txKbps) "Inbound RX" else "Outbound TX"
                    createAndNotifyAlert(
                        severity = if (peak >= threshold * 2.5f) "CRITICAL" else "HIGH",
                        category = "TRAFFIC_SPIKE",
                        title = "$direction Throughput Spike Detected",
                        details = "Observed ${"%.1f".format(peak)} KB/s on ${sample.transport} (threshold ${"%.0f".format(threshold)} KB/s).",
                        indicator = sample.transport,
                    )
                    verifyAllChains()
                }
            }
        }
    }

    private suspend fun createAndNotifyAlert(
        severity: String,
        category: String,
        title: String,
        details: String,
        indicator: String,
    ) {
        val alert = repository.appendBreachAlert(severity, category, title, details, indicator)
        if (severity == "CRITICAL" || severity == "HIGH") {
            notifier.notifyBreach(
                id = alert.id.toInt().coerceAtLeast(1),
                title = "[$severity] $title",
                message = details,
                isCritical = severity == "CRITICAL",
            )
        }
    }

    fun onNotificationCopied() {
        emitMessage("Copied to clipboard")
    }

    private fun emitMessage(message: String) {
        _snackbar.tryEmit(message)
    }
}
