package com.example

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.EnhancedEncryption
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.outlined.DarkMode
import androidx.compose.material.icons.outlined.EnhancedEncryption
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.LightMode
import androidx.compose.material.icons.outlined.NetworkCheck
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.ui.NavTab
import com.example.ui.SentinelViewModel
import com.example.ui.components.PulsingDot
import com.example.ui.screens.CryptoLabScreen
import com.example.ui.screens.MonitorScreen
import com.example.ui.screens.OverviewScreen
import com.example.ui.screens.ThreatDetailScreen
import com.example.ui.screens.ThreatsScreen
import com.example.ui.theme.SentinelNetTheme
import com.example.ui.theme.SentinelThemeTokens

class MainActivity : ComponentActivity() {
    private val viewModel: SentinelViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            val darkTheme by viewModel.darkTheme.collectAsStateWithLifecycle()
            SentinelNetTheme(darkTheme = darkTheme) {
                SentinelApp(viewModel = viewModel, darkTheme = darkTheme)
            }
        }
    }
}

private data class NavItem(
    val tab: NavTab,
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
)

private val NAV_ITEMS = listOf(
    NavItem(NavTab.OVERVIEW, R.string.nav_overview, Icons.Filled.Home, Icons.Outlined.Home),
    NavItem(NavTab.THREATS, R.string.nav_threats, Icons.Filled.Shield, Icons.Outlined.Shield),
    NavItem(NavTab.MONITOR, R.string.nav_monitor, Icons.Filled.NetworkCheck, Icons.Outlined.NetworkCheck),
    NavItem(NavTab.CRYPTO, R.string.nav_crypto, Icons.Filled.EnhancedEncryption, Icons.Outlined.EnhancedEncryption),
)

@Composable
private fun SentinelApp(
    viewModel: SentinelViewModel,
    darkTheme: Boolean,
) {
    val activeTab by viewModel.activeTab.collectAsStateWithLifecycle()
    val selectedThreat by viewModel.selectedThreat.collectAsStateWithLifecycle()
    val posture by viewModel.posture.collectAsStateWithLifecycle()
    val telemetry by viewModel.telemetry.collectAsStateWithLifecycle()
    val trafficSeries by viewModel.trafficSeries.collectAsStateWithLifecycle()
    val peakRxKbps by viewModel.peakRxKbps.collectAsStateWithLifecycle()
    val peakTxKbps by viewModel.peakTxKbps.collectAsStateWithLifecycle()
    val monitoringActive by viewModel.monitoringActive.collectAsStateWithLifecycle()
    val spikeThresholdKbps by viewModel.spikeThresholdKbps.collectAsStateWithLifecycle()
    val syncStatus by viewModel.syncStatus.collectAsStateWithLifecycle()
    val threats by viewModel.threats.collectAsStateWithLifecycle()
    val filteredThreats by viewModel.filteredThreats.collectAsStateWithLifecycle()
    val threatQuery by viewModel.threatQuery.collectAsStateWithLifecycle()
    val threatFilter by viewModel.threatFilter.collectAsStateWithLifecycle()
    val kevCount by viewModel.kevCount.collectAsStateWithLifecycle()
    val c2Count by viewModel.c2Count.collectAsStateWithLifecycle()
    val alerts by viewModel.alerts.collectAsStateWithLifecycle()
    val filteredAlerts by viewModel.filteredAlerts.collectAsStateWithLifecycle()
    val alertFilter by viewModel.alertFilter.collectAsStateWithLifecycle()
    val alertChainReport by viewModel.alertChainReport.collectAsStateWithLifecycle()
    val auditLogs by viewModel.auditLogs.collectAsStateWithLifecycle()
    val auditChainReport by viewModel.auditChainReport.collectAsStateWithLifecycle()
    val notificationGranted by viewModel.notificationGranted.collectAsStateWithLifecycle()
    val iocInput by viewModel.iocInput.collectAsStateWithLifecycle()
    val iocResult by viewModel.iocResult.collectAsStateWithLifecycle()
    val cryptoState by viewModel.cryptoState.collectAsStateWithLifecycle()

    val openAlertsCount = remember(alerts) { alerts.count { !it.resolved } }
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(Unit) {
        viewModel.snackbar.collect { msg ->
            snackbarHostState.showSnackbar(msg)
        }
    }

    val notifyCopied: () -> Unit = {
        viewModel.onNotificationCopied()
    }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background,
    ) {
        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val useRail = maxWidth >= 840.dp

            Scaffold(
                containerColor = MaterialTheme.colorScheme.background,
                contentWindowInsets = WindowInsets.safeDrawing,
                snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
                bottomBar = {
                    if (!useRail && selectedThreat == null) {
                        Column {
                            HorizontalDivider(color = SentinelThemeTokens.colors.borderSubtle)
                            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                                NAV_ITEMS.forEach { item ->
                                    val selected = activeTab == item.tab
                                    NavigationBarItem(
                                        selected = selected,
                                        onClick = { viewModel.selectTab(item.tab) },
                                        modifier = Modifier.testTag("nav_${item.tab.name.lowercase()}"),
                                        icon = {
                                            NavBadgeIcon(
                                                item = item,
                                                selected = selected,
                                                openAlerts = openAlertsCount,
                                            )
                                        },
                                        label = { Text(stringResource(item.labelRes)) },
                                    )
                                }
                            }
                        }
                    }
                },
            ) { innerPadding ->
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding),
                ) {
                    if (useRail && selectedThreat == null) {
                        NavigationRail(containerColor = MaterialTheme.colorScheme.surface) {
                            Spacer(Modifier.weight(1f))
                            NAV_ITEMS.forEach { item ->
                                val selected = activeTab == item.tab
                                NavigationRailItem(
                                    selected = selected,
                                    onClick = { viewModel.selectTab(item.tab) },
                                    modifier = Modifier.testTag("rail_${item.tab.name.lowercase()}"),
                                    icon = {
                                        NavBadgeIcon(
                                            item = item,
                                            selected = selected,
                                            openAlerts = openAlertsCount,
                                        )
                                    },
                                    label = { Text(stringResource(item.labelRes)) },
                                )
                            }
                            Spacer(Modifier.weight(1f))
                        }
                        VerticalDivider(
                            color = SentinelThemeTokens.colors.borderSubtle,
                            modifier = Modifier.fillMaxHeight(),
                        )
                    }

                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight(),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        // Compact Tactical Brand Top Bar
                        if (selectedThreat == null) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .widthIn(max = 900.dp)
                                    .padding(horizontal = 16.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                PulsingDot(
                                    color = if (telemetry.connected) SentinelThemeTokens.colors.cyan else SentinelThemeTokens.colors.amber,
                                    active = monitoringActive,
                                    size = 9.dp,
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = stringResource(R.string.app_name),
                                    style = MaterialTheme.typography.titleLarge,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = "SOC",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = SentinelThemeTokens.colors.cyan,
                                )
                                Spacer(Modifier.weight(1f))
                                IconButton(
                                    onClick = viewModel::toggleTheme,
                                    modifier = Modifier.testTag("theme_toggle_button"),
                                ) {
                                    Icon(
                                        imageVector = if (darkTheme) Icons.Outlined.LightMode else Icons.Outlined.DarkMode,
                                        contentDescription = if (darkTheme) "Switch to light theme" else "Switch to dark theme",
                                        modifier = Modifier.size(20.dp),
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                            HorizontalDivider(color = SentinelThemeTokens.colors.borderSubtle)
                        }

                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth()
                                .widthIn(max = 900.dp),
                        ) {
                            val currentThreat = selectedThreat
                            if (currentThreat != null) {
                                ThreatDetailScreen(
                                    threat = currentThreat,
                                    onBack = viewModel::closeThreatDetail,
                                    onEscalateAlert = viewModel::escalateThreatToAlert,
                                    onCopied = notifyCopied,
                                )
                            } else {
                                AnimatedContent(
                                    targetState = activeTab,
                                    transitionSpec = { fadeIn() togetherWith fadeOut() },
                                    label = "tabTransition",
                                ) { tab ->
                                    when (tab) {
                                        NavTab.OVERVIEW -> OverviewScreen(
                                            posture = posture,
                                            telemetry = telemetry,
                                            trafficSeries = trafficSeries,
                                            syncStatus = syncStatus,
                                            kevCount = kevCount,
                                            c2Count = c2Count,
                                            alerts = alerts,
                                            threats = threats,
                                            alertChainReport = alertChainReport,
                                            onSyncNow = { viewModel.syncThreatFeeds(silent = false) },
                                            onRunAudit = viewModel::runSecurityAudit,
                                            onNavigate = viewModel::selectTab,
                                            onOpenThreat = viewModel::openThreatDetail,
                                        )

                                        NavTab.THREATS -> ThreatsScreen(
                                            threats = filteredThreats,
                                            query = threatQuery,
                                            activeFilter = threatFilter,
                                            syncStatus = syncStatus,
                                            iocInput = iocInput,
                                            iocResult = iocResult,
                                            onQueryChange = viewModel::updateThreatQuery,
                                            onFilterChange = viewModel::selectThreatFilter,
                                            onSyncNow = { viewModel.syncThreatFeeds(silent = false) },
                                            onIocInputChange = viewModel::updateIocInput,
                                            onAnalyzeIoc = viewModel::analyzeIoc,
                                            onClearIoc = viewModel::clearIocResult,
                                            onOpenThreat = viewModel::openThreatDetail,
                                            onCopied = notifyCopied,
                                        )

                                        NavTab.MONITOR -> MonitorScreen(
                                            telemetry = telemetry,
                                            trafficSeries = trafficSeries,
                                            peakRxKbps = peakRxKbps,
                                            peakTxKbps = peakTxKbps,
                                            monitoringActive = monitoringActive,
                                            spikeThresholdKbps = spikeThresholdKbps,
                                            alerts = filteredAlerts,
                                            alertFilter = alertFilter,
                                            chainReport = alertChainReport,
                                            notificationGranted = notificationGranted,
                                            onToggleMonitoring = viewModel::toggleMonitoring,
                                            onThresholdChange = viewModel::updateSpikeThreshold,
                                            onRunAudit = viewModel::runSecurityAudit,
                                            onVerifyChain = viewModel::verifyAllChains,
                                            onClearAlerts = viewModel::clearAllAlerts,
                                            onSelectFilter = viewModel::selectAlertFilter,
                                            onToggleResolved = viewModel::toggleAlertResolved,
                                            onDeleteAlert = viewModel::deleteAlert,
                                            onNotificationPermissionResult = viewModel::onNotificationPermissionResult,
                                        )

                                        NavTab.CRYPTO -> CryptoLabScreen(
                                            state = cryptoState,
                                            auditLogs = auditLogs,
                                            auditChainReport = auditChainReport,
                                            onSelectTool = viewModel::selectCryptoTool,
                                            onSelectHashAlgorithm = viewModel::selectHashAlgorithm,
                                            onHashInputChange = viewModel::updateHashInput,
                                            onExpectedHashChange = viewModel::updateExpectedHash,
                                            onHashFilePicked = viewModel::hashSelectedFile,
                                            onLogHash = viewModel::logCurrentHash,
                                            onHmacKeyChange = viewModel::updateHmacKey,
                                            onComputeHmac = viewModel::computeHmac,
                                            onCipherModeChange = viewModel::setCipherMode,
                                            onUseKeystoreChange = viewModel::setUseKeystore,
                                            onCipherInputChange = viewModel::updateCipherInput,
                                            onCipherPassphraseChange = viewModel::updateCipherPassphrase,
                                            onExecuteCipher = viewModel::executeCipher,
                                            onSwapToDecrypt = viewModel::swapCipherOutputToDecrypt,
                                            onVerifyAuditChain = viewModel::verifyAllChains,
                                            onClearAuditLogs = viewModel::clearAuditLogs,
                                            onCopied = notifyCopied,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun NavBadgeIcon(
    item: NavItem,
    selected: Boolean,
    openAlerts: Int,
) {
    val icon = if (selected) item.selectedIcon else item.unselectedIcon
    if (item.tab == NavTab.MONITOR && openAlerts > 0) {
        BadgedBox(
            badge = {
                Badge(containerColor = SentinelThemeTokens.colors.crimson) {
                    Text(if (openAlerts > 99) "99+" else openAlerts.toString())
                }
            },
        ) {
            Icon(icon, contentDescription = stringResource(item.labelRes))
        }
    } else {
        Icon(icon, contentDescription = stringResource(item.labelRes))
    }
}
