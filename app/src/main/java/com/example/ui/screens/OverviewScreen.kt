package com.example.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowForward
import androidx.compose.material.icons.outlined.EnhancedEncryption
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.NetworkCheck
import androidx.compose.material.icons.outlined.NotificationsActive
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.BreachAlertEntity
import com.example.data.local.ThreatEntity
import com.example.security.ChainVerificationReport
import com.example.security.NetworkTelemetry
import com.example.ui.NavTab
import com.example.ui.PostureBreakdown
import com.example.ui.SyncStatus
import com.example.ui.TrafficSample
import com.example.ui.components.NetworkTrafficChart
import com.example.ui.components.PostureGauge
import com.example.ui.components.PulsingDot
import com.example.ui.components.SentinelCard
import com.example.ui.components.SeverityBadge
import com.example.ui.components.formatRate
import com.example.ui.components.formatTimestamp
import com.example.ui.components.severityColors
import com.example.ui.theme.SentinelThemeTokens

@Composable
fun OverviewScreen(
    posture: PostureBreakdown,
    telemetry: NetworkTelemetry,
    trafficSeries: List<TrafficSample>,
    syncStatus: SyncStatus,
    kevCount: Int,
    c2Count: Int,
    alerts: List<BreachAlertEntity>,
    threats: List<ThreatEntity>,
    alertChainReport: ChainVerificationReport?,
    onSyncNow: () -> Unit,
    onRunAudit: () -> Unit,
    onNavigate: (NavTab) -> Unit,
    onOpenThreat: (ThreatEntity) -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = SentinelThemeTokens.colors
    val openAlerts = alerts.count { !it.resolved }
    val criticalAlerts = alerts.count { !it.resolved && it.severity == "CRITICAL" }
    val topThreats = threats.take(4)

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Hero Posture Card with generated radar mesh background
        item {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(20.dp)),
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, tokens.border),
            ) {
                Box(modifier = Modifier.fillMaxWidth()) {
                    Image(
                        painter = painterResource(id = R.drawable.img_sentinel_hero),
                        contentDescription = null,
                        contentScale = ContentScale.Crop,
                        alpha = 0.55f,
                        modifier = Modifier.matchParentSize(),
                    )
                    Box(
                        modifier = Modifier
                            .matchParentSize()
                            .background(
                                Brush.horizontalGradient(
                                    listOf(
                                        MaterialTheme.colorScheme.surface.copy(alpha = 0.94f),
                                        MaterialTheme.colorScheme.surface.copy(alpha = 0.65f),
                                    ),
                                ),
                            ),
                    )
                    Column(modifier = Modifier.padding(18.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    PulsingDot(
                                        color = if (syncStatus.isLiveOk) tokens.emerald else tokens.amber,
                                        active = syncStatus.isSyncing || telemetry.connected,
                                    )
                                    Text(
                                        text = if (syncStatus.isSyncing) "SYNCING THREAT FEEDS"
                                        else "INTEL ${syncStatus.label.uppercase()}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = if (syncStatus.isLiveOk) tokens.emerald else tokens.amber,
                                    )
                                }
                                Spacer(Modifier.height(6.dp))
                                Text(
                                    text = "Security Posture",
                                    style = MaterialTheme.typography.headlineLarge,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = posture.summary,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            Spacer(Modifier.width(12.dp))
                            PostureGauge(score = posture.score, grade = posture.grade, size = 104.dp)
                        }

                        Spacer(Modifier.height(14.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Button(
                                onClick = onRunAudit,
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("overview_audit_button"),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = MaterialTheme.colorScheme.primary,
                                    contentColor = MaterialTheme.colorScheme.onPrimary,
                                ),
                            ) {
                                Icon(
                                    Icons.Outlined.Security,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp),
                                )
                                Spacer(Modifier.width(6.dp))
                                Text("Run Audit", maxLines = 1)
                            }
                            OutlinedButton(
                                onClick = onSyncNow,
                                enabled = !syncStatus.isSyncing,
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("overview_sync_button"),
                                border = BorderStroke(1.dp, tokens.border),
                            ) {
                                if (syncStatus.isSyncing) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(16.dp),
                                        strokeWidth = 2.dp,
                                    )
                                } else {
                                    Icon(
                                        Icons.Outlined.Refresh,
                                        contentDescription = null,
                                        modifier = Modifier.size(18.dp),
                                    )
                                }
                                Spacer(Modifier.width(6.dp))
                                Text("Sync Feeds", maxLines = 1)
                            }
                        }
                    }
                }
            }
        }

        // KPI Grid (2 x 2)
        item {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    MetricTile(
                        title = "CISA KEV CVEs",
                        value = kevCount.toString(),
                        subtitle = if (syncStatus.catalogVersion != null) "v${syncStatus.catalogVersion}" else "Live catalog",
                        icon = Icons.Outlined.Shield,
                        accent = tokens.cyan,
                        onClick = { onNavigate(NavTab.THREATS) },
                        modifier = Modifier.weight(1f),
                    )
                    MetricTile(
                        title = "Active C2 IPs",
                        value = c2Count.toString(),
                        subtitle = "Feodo Tracker",
                        icon = Icons.Outlined.Hub,
                        accent = if (c2Count > 0) tokens.crimson else tokens.emerald,
                        onClick = { onNavigate(NavTab.THREATS) },
                        modifier = Modifier.weight(1f),
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    MetricTile(
                        title = "Open Alerts",
                        value = openAlerts.toString(),
                        subtitle = if (criticalAlerts > 0) "$criticalAlerts critical" else "Ledger monitored",
                        icon = Icons.Outlined.NotificationsActive,
                        accent = if (criticalAlerts > 0) tokens.crimson else if (openAlerts > 0) tokens.amber else tokens.emerald,
                        onClick = { onNavigate(NavTab.MONITOR) },
                        modifier = Modifier.weight(1f),
                    )
                    MetricTile(
                        title = "Hash Chain",
                        value = if (alertChainReport?.valid != false) "VALID" else "TAMPER",
                        subtitle = "${alertChainReport?.totalEntries ?: alerts.size} blocks",
                        icon = Icons.Outlined.VerifiedUser,
                        accent = if (alertChainReport?.valid != false) tokens.emerald else tokens.crimson,
                        onClick = { onNavigate(NavTab.CRYPTO) },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }

        // Live Traffic Telemetry Card
        item {
            SentinelCard(
                onClick = { onNavigate(NavTab.MONITOR) },
                modifier = Modifier.testTag("overview_traffic_card"),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            Icons.Outlined.NetworkCheck,
                            contentDescription = null,
                            tint = tokens.cyan,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Column {
                            Text(
                                text = "Live Network Traffic",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                text = telemetry.transport,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text(
                            text = "↓ ${formatRate(telemetry.rxKbps)}",
                            style = MaterialTheme.typography.labelMedium,
                            color = tokens.cyan,
                        )
                        Text(
                            text = "↑ ${formatRate(telemetry.txKbps)}",
                            style = MaterialTheme.typography.labelMedium,
                            color = tokens.emerald,
                        )
                    }
                }
                Spacer(Modifier.height(10.dp))
                NetworkTrafficChart(samples = trafficSeries, height = 132.dp)
            }
        }

        // Quick Tools Row
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                QuickActionChip(
                    title = "Hash & AES-GCM",
                    subtitle = "Crypto Vault",
                    icon = Icons.Outlined.EnhancedEncryption,
                    accent = tokens.cyan,
                    onClick = { onNavigate(NavTab.CRYPTO) },
                    modifier = Modifier.weight(1f),
                )
                QuickActionChip(
                    title = "IOC Analyzer",
                    subtitle = "Check URL / IP",
                    icon = Icons.Outlined.WarningAmber,
                    accent = tokens.amber,
                    onClick = { onNavigate(NavTab.THREATS) },
                    modifier = Modifier.weight(1f),
                )
            }
        }

        // Top Live Threats Preview
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "Priority Threat Feed",
                    style = MaterialTheme.typography.titleLarge,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                OutlinedButton(
                    onClick = { onNavigate(NavTab.THREATS) },
                    border = BorderStroke(1.dp, tokens.borderSubtle),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                ) {
                    Text("View All", style = MaterialTheme.typography.labelLarge)
                    Spacer(Modifier.width(4.dp))
                    Icon(
                        Icons.AutoMirrored.Outlined.ArrowForward,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                }
            }
        }

        if (topThreats.isEmpty()) {
            item {
                SentinelCard {
                    Text(
                        text = if (syncStatus.isSyncing) {
                            "Fetching live CISA KEV and Feodo Tracker threat feeds…"
                        } else {
                            "No threat records cached yet. Tap Sync Feeds to pull live threat intelligence."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            items(topThreats, key = { it.id }) { threat ->
                val (fg, bg) = severityColors(
                    if (threat.knownRansomware) "RANSOMWARE" else threat.severity,
                )
                SentinelCard(onClick = { onOpenThreat(threat) }) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = threat.indicator,
                            style = MaterialTheme.typography.labelMedium,
                            color = tokens.cyan,
                        )
                        SeverityBadge(
                            label = if (threat.knownRansomware) "RANSOMWARE" else threat.severity,
                            color = fg,
                            containerColor = bg,
                        )
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = threat.title,
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "${threat.vendorOrFamily} • ${threat.productOrCountry}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }

        syncStatus.lastSyncedAt?.let { ts ->
            item {
                Text(
                    text = "Last intelligence sync: ${formatTimestamp(ts)} • Sources: CISA KEV & Abuse.ch Feodo Tracker",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(vertical = 4.dp),
                )
            }
        }
    }
}

@Composable
private fun MetricTile(
    title: String,
    value: String,
    subtitle: String,
    icon: ImageVector,
    accent: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    SentinelCard(onClick = onClick, modifier = modifier) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Icon(
                icon,
                contentDescription = null,
                tint = accent,
                modifier = Modifier.size(18.dp),
            )
        }
        Spacer(Modifier.height(8.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.headlineMedium,
            color = MaterialTheme.colorScheme.onSurface,
            fontWeight = FontWeight.Bold,
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = subtitle,
            style = MaterialTheme.typography.labelSmall,
            color = accent,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun QuickActionChip(
    title: String,
    subtitle: String,
    icon: ImageVector,
    accent: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    SentinelCard(onClick = onClick, modifier = modifier) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(36.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(accent.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, contentDescription = null, tint = accent, modifier = Modifier.size(20.dp))
            }
            Spacer(Modifier.width(10.dp))
            Column {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                )
            }
        }
    }
}
