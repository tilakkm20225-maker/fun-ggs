package com.example.ui.screens

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.DoneAll
import androidx.compose.material.icons.outlined.GppBad
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.NotificationsActive
import androidx.compose.material.icons.outlined.NotificationsOff
import androidx.compose.material.icons.outlined.Pause
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.outlined.VpnKey
import androidx.compose.material.icons.outlined.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.data.local.BreachAlertEntity
import com.example.security.ChainVerificationReport
import com.example.security.CryptoEngine
import com.example.security.NetworkTelemetry
import com.example.ui.AlertFilter
import com.example.ui.TrafficSample
import com.example.ui.components.NetworkTrafficChart
import com.example.ui.components.PulsingDot
import com.example.ui.components.SentinelCard
import com.example.ui.components.SeverityBadge
import com.example.ui.components.formatBytes
import com.example.ui.components.formatRate
import com.example.ui.components.formatTimestamp
import com.example.ui.components.severityColors
import com.example.ui.theme.SentinelThemeTokens

@Composable
fun MonitorScreen(
    telemetry: NetworkTelemetry,
    trafficSeries: List<TrafficSample>,
    peakRxKbps: Float,
    peakTxKbps: Float,
    monitoringActive: Boolean,
    spikeThresholdKbps: Float,
    alerts: List<BreachAlertEntity>,
    alertFilter: AlertFilter,
    chainReport: ChainVerificationReport?,
    notificationGranted: Boolean,
    onToggleMonitoring: () -> Unit,
    onThresholdChange: (Float) -> Unit,
    onRunAudit: () -> Unit,
    onVerifyChain: () -> Unit,
    onClearAlerts: () -> Unit,
    onSelectFilter: (AlertFilter) -> Unit,
    onToggleResolved: (BreachAlertEntity) -> Unit,
    onDeleteAlert: (Long) -> Unit,
    onNotificationPermissionResult: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = SentinelThemeTokens.colors
    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
        onResult = onNotificationPermissionResult,
    )

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Title & Live Toggle
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Network & Alerts",
                        style = MaterialTheme.typography.headlineLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        PulsingDot(
                            color = if (monitoringActive) tokens.emerald else tokens.amber,
                            active = monitoringActive,
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = if (monitoringActive) "Live TrafficStats telemetry (1.5s)" else "Monitoring paused",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                OutlinedButton(
                    onClick = onToggleMonitoring,
                    modifier = Modifier.testTag("monitor_toggle_button"),
                    border = BorderStroke(1.dp, tokens.border),
                ) {
                    Icon(
                        if (monitoringActive) Icons.Outlined.Pause else Icons.Outlined.PlayArrow,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(4.dp))
                    Text(if (monitoringActive) "Pause" else "Resume")
                }
            }
        }

        // Live Traffic Chart Card
        item {
            SentinelCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text(
                            text = "Throughput Stream",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = "Peak ↓ ${formatRate(peakRxKbps)}  •  ↑ ${formatRate(peakTxKbps)}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("↓ ${formatRate(telemetry.rxKbps)}", style = MaterialTheme.typography.labelMedium, color = tokens.cyan)
                        Text("↑ ${formatRate(telemetry.txKbps)}", style = MaterialTheme.typography.labelMedium, color = tokens.emerald)
                    }
                }
                Spacer(Modifier.height(10.dp))
                NetworkTrafficChart(samples = trafficSeries, height = 168.dp)
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    StatMini(label = "Session RX", value = formatBytes(telemetry.totalSessionRxBytes))
                    StatMini(label = "Session TX", value = formatBytes(telemetry.totalSessionTxBytes))
                    StatMini(label = "Link Down", value = "${telemetry.downstreamMbps} Mbps")
                    StatMini(label = "Link Up", value = "${telemetry.upstreamMbps} Mbps")
                }
                Spacer(Modifier.height(10.dp))
                Text(
                    text = "Anomaly Spike Threshold: ${formatRate(spikeThresholdKbps)}",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Slider(
                    value = spikeThresholdKbps,
                    onValueChange = onThresholdChange,
                    valueRange = 200f..10000f,
                    modifier = Modifier.testTag("spike_threshold_slider"),
                )
            }
        }

        // Interface Security Posture Card
        item {
            SentinelCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Outlined.Wifi, contentDescription = null, tint = tokens.cyan, modifier = Modifier.size(20.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "Interface: ${telemetry.transport}",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                    }
                    SeverityBadge(
                        label = if (telemetry.isValidated) "VALIDATED" else if (telemetry.connected) "UNVALIDATED" else "OFFLINE",
                        color = if (telemetry.isValidated) tokens.emerald else tokens.amber,
                        containerColor = if (telemetry.isValidated) tokens.emeraldContainer else tokens.amberContainer,
                    )
                }
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SeverityBadge(
                        label = if (telemetry.isVpnActive) "VPN ENCRYPTED" else "NO VPN",
                        color = if (telemetry.isVpnActive) tokens.emerald else tokens.amber,
                        containerColor = if (telemetry.isVpnActive) tokens.emeraldContainer else tokens.amberContainer,
                    )
                    SeverityBadge(
                        label = if (telemetry.isMetered) "METERED" else "UNMETERED",
                        color = tokens.cyan,
                        containerColor = tokens.cyanContainer,
                    )
                }
                Spacer(Modifier.height(8.dp))
                telemetry.securityNotes.forEach { note ->
                    Row(
                        modifier = Modifier.padding(vertical = 2.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Icon(
                            Icons.Outlined.VpnKey,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier
                                .padding(top = 2.dp)
                                .size(14.dp),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = note,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = onRunAudit,
                        modifier = Modifier
                            .weight(1f)
                            .testTag("monitor_run_audit"),
                    ) {
                        Icon(Icons.Outlined.Security, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Run Audit", maxLines = 1)
                    }
                    OutlinedButton(
                        onClick = {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                permissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                            } else {
                                onNotificationPermissionResult(true)
                            }
                        },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("monitor_notify_permission"),
                        border = BorderStroke(1.dp, tokens.border),
                    ) {
                        Icon(
                            if (notificationGranted) Icons.Outlined.NotificationsActive else Icons.Outlined.NotificationsOff,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                            tint = if (notificationGranted) tokens.emerald else tokens.amber,
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(if (notificationGranted) "Alerts On" else "Enable Push", maxLines = 1)
                    }
                }
            }
        }

        // Hash-Chain Integrity Banner
        item {
            val valid = chainReport?.valid != false
            val accent = if (valid) tokens.emerald else tokens.crimson
            val bg = if (valid) tokens.emeraldContainer else tokens.crimsonContainer
            SentinelCard(borderColor = accent.copy(alpha = 0.5f), containerColor = bg.copy(alpha = 0.35f)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(
                        modifier = Modifier.weight(1f),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            if (valid) Icons.Outlined.VerifiedUser else Icons.Outlined.GppBad,
                            contentDescription = null,
                            tint = accent,
                            modifier = Modifier.size(22.dp),
                        )
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text(
                                text = if (valid) "Alert Hash Chain Verified" else "Tamper Detected in Alert Chain",
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                text = if (chainReport != null) {
                                    "${chainReport.totalEntries} block(s) • Head ${CryptoEngine.shortHash(chainReport.headHash, 6, 6)}"
                                } else {
                                    "SHA-256 linked ledger active"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = accent,
                            )
                        }
                    }
                    OutlinedButton(
                        onClick = onVerifyChain,
                        modifier = Modifier.testTag("verify_alert_chain_button"),
                        border = BorderStroke(1.dp, accent.copy(alpha = 0.6f)),
                    ) {
                        Text("Verify", color = accent)
                    }
                }
            }
        }

        // Breach Alerts Header & Filter
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Breach Alerts Ledger",
                    style = MaterialTheme.typography.titleLarge,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                if (alerts.isNotEmpty()) {
                    OutlinedButton(
                        onClick = onClearAlerts,
                        border = BorderStroke(1.dp, tokens.borderSubtle),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    ) {
                        Text("Reset")
                    }
                }
            }
        }

        item {
            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                items(AlertFilter.entries) { filter ->
                    FilterChip(
                        selected = filter == alertFilter,
                        onClick = { onSelectFilter(filter) },
                        label = { Text(filter.label) },
                        modifier = Modifier.testTag("alert_filter_${filter.name.lowercase()}"),
                    )
                }
            }
        }

        if (alerts.isEmpty()) {
            item {
                SentinelCard {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 18.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Icon(
                            Icons.Outlined.CheckCircle,
                            contentDescription = null,
                            tint = tokens.emerald,
                            modifier = Modifier.size(32.dp),
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = "No breach alerts logged",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = "Tap Run Audit above or escalate a threat from the Threats tab.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        } else {
            items(alerts, key = { it.id }) { alert ->
                val (fg, bg) = severityColors(if (alert.resolved) "OK" else alert.severity)
                SentinelCard(
                    borderColor = if (alert.resolved) tokens.borderSubtle else fg.copy(alpha = 0.4f),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        SeverityBadge(
                            label = if (alert.resolved) "RESOLVED" else alert.severity,
                            color = fg,
                            containerColor = bg,
                        )
                        Text(
                            text = formatTimestamp(alert.timestamp),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = alert.title,
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = alert.details,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(
                                Icons.Outlined.Link,
                                contentDescription = null,
                                tint = tokens.cyan,
                                modifier = Modifier.size(14.dp),
                            )
                            Spacer(Modifier.width(4.dp))
                            Text(
                                text = "${CryptoEngine.shortHash(alert.prevHash, 4, 4)} → ${CryptoEngine.shortHash(alert.entryHash, 6, 4)}",
                                style = MaterialTheme.typography.labelSmall,
                                color = tokens.cyan,
                            )
                        }
                        Row {
                            IconButton(onClick = { onToggleResolved(alert) }) {
                                Icon(
                                    Icons.Outlined.DoneAll,
                                    contentDescription = if (alert.resolved) "Reopen alert" else "Resolve alert",
                                    tint = if (alert.resolved) tokens.emerald else MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(20.dp),
                                )
                            }
                            IconButton(onClick = { onDeleteAlert(alert.id) }) {
                                Icon(
                                    Icons.Outlined.DeleteOutline,
                                    contentDescription = "Delete alert",
                                    tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.size(20.dp),
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun StatMini(label: String, value: String) {
    Column {
        Text(
            text = label.uppercase(),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}
