package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Clear
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Policy
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.TravelExplore
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.ThreatEntity
import com.example.security.CryptoEngine
import com.example.security.IocAnalysisResult
import com.example.ui.SyncStatus
import com.example.ui.ThreatFilter
import com.example.ui.components.HashCopyRow
import com.example.ui.components.SentinelCard
import com.example.ui.components.SeverityBadge
import com.example.ui.components.severityColors
import com.example.ui.theme.SentinelThemeTokens

@Composable
fun ThreatsScreen(
    threats: List<ThreatEntity>,
    query: String,
    activeFilter: ThreatFilter,
    syncStatus: SyncStatus,
    iocInput: String,
    iocResult: IocAnalysisResult?,
    onQueryChange: (String) -> Unit,
    onFilterChange: (ThreatFilter) -> Unit,
    onSyncNow: () -> Unit,
    onIocInputChange: (String) -> Unit,
    onAnalyzeIoc: () -> Unit,
    onClearIoc: () -> Unit,
    onOpenThreat: (ThreatEntity) -> Unit,
    onCopied: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = SentinelThemeTokens.colors
    var analyzerExpanded by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Header + Live Sync
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Threat Intelligence",
                        style = MaterialTheme.typography.headlineLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = syncStatus.detail ?: "CISA KEV & Abuse.ch Feodo C2",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                OutlinedButton(
                    onClick = onSyncNow,
                    enabled = !syncStatus.isSyncing,
                    modifier = Modifier.testTag("threats_sync_button"),
                    border = BorderStroke(1.dp, tokens.border),
                ) {
                    if (syncStatus.isSyncing) {
                        CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                    } else {
                        Icon(Icons.Outlined.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                    }
                    Spacer(Modifier.width(6.dp))
                    Text("Fetch")
                }
            }
        }

        // Expandable IOC / URL / IP / Hash Heuristic Analyzer
        item {
            SentinelCard(borderColor = tokens.cyan.copy(alpha = 0.45f)) {
                Surface(
                    onClick = { analyzerExpanded = !analyzerExpanded },
                    color = MaterialTheme.colorScheme.surface,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("ioc_analyzer_toggle"),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 4.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                Icons.Outlined.TravelExplore,
                                contentDescription = null,
                                tint = tokens.cyan,
                                modifier = Modifier.size(20.dp),
                            )
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text(
                                    text = "IOC & URL Risk Analyzer",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Text(
                                    text = "Scan IPs, URLs, CVEs, domains, or hashes locally",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        Icon(
                            if (analyzerExpanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                            contentDescription = if (analyzerExpanded) "Collapse analyzer" else "Expand analyzer",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }

                AnimatedVisibility(visible = analyzerExpanded || iocResult != null) {
                    Column(modifier = Modifier.padding(top = 12.dp)) {
                        OutlinedTextField(
                            value = iocInput,
                            onValueChange = onIocInputChange,
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("ioc_input_field"),
                            label = { Text("URL, IPv4, CVE-ID, Domain, or Hash") },
                            placeholder = { Text("http://198.51.100.12:4444/update.exe") },
                            singleLine = true,
                            trailingIcon = {
                                if (iocInput.isNotEmpty()) {
                                    IconButton(onClick = { onIocInputChange(""); onClearIoc() }) {
                                        Icon(Icons.Outlined.Clear, contentDescription = "Clear indicator")
                                    }
                                }
                            },
                        )
                        Spacer(Modifier.height(10.dp))
                        Button(
                            onClick = onAnalyzeIoc,
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("ioc_analyze_button"),
                        ) {
                            Icon(Icons.Outlined.Policy, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Text("Analyze Indicator & Hash")
                        }

                        iocResult?.let { res ->
                            val (fg, bg) = severityColors(res.verdict)
                            Spacer(Modifier.height(12.dp))
                            HorizontalDivider(color = tokens.borderSubtle)
                            Spacer(Modifier.height(12.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "${res.detectedType} • Risk ${res.riskScore}/100",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                SeverityBadge(label = res.verdict, color = fg, containerColor = bg)
                            }
                            Spacer(Modifier.height(8.dp))
                            res.findings.forEach { finding ->
                                Text(
                                    text = "• $finding",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(vertical = 2.dp),
                                )
                            }
                            Spacer(Modifier.height(8.dp))
                            HashCopyRow(
                                label = "SHA-256 Indicator Digest",
                                value = res.sha256,
                                onCopied = onCopied,
                            )
                            Spacer(Modifier.height(8.dp))
                            res.guidelines.forEach { g ->
                                Text(
                                    text = "[${g.framework} ${g.control}] ${g.recommendation}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = tokens.emerald,
                                    modifier = Modifier.padding(vertical = 2.dp),
                                )
                            }
                        }
                    }
                }
            }
        }

        // Search input
        item {
            OutlinedTextField(
                value = query,
                onValueChange = onQueryChange,
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("threats_search_input"),
                placeholder = { Text("Search CVE, vendor, malware, or IP…") },
                leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null) },
                trailingIcon = {
                    if (query.isNotEmpty()) {
                        IconButton(onClick = { onQueryChange("") }) {
                            Icon(Icons.Outlined.Clear, contentDescription = "Clear search")
                        }
                    }
                },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
            )
        }

        // Filter Chips
        item {
            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                items(ThreatFilter.entries) { filter ->
                    FilterChip(
                        selected = filter == activeFilter,
                        onClick = { onFilterChange(filter) },
                        label = { Text(filter.label) },
                        modifier = Modifier.testTag("filter_${filter.name.lowercase()}"),
                    )
                }
            }
        }

        if (threats.isEmpty()) {
            item {
                SentinelCard {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 18.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Icon(
                            Icons.Outlined.Shield,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(34.dp),
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            text = if (syncStatus.isSyncing) "Loading live feeds…" else "No matching threat records",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "Tap Fetch to sync CISA KEV and Abuse.ch Feodo Tracker feeds, or adjust your filter.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        } else {
            items(threats, key = { it.id }) { threat ->
                val badgeText = when {
                    threat.source == "FEODO_C2" -> "C2 BOTNET"
                    threat.knownRansomware -> "RANSOMWARE"
                    else -> threat.severity
                }
                val (fg, bg) = severityColors(
                    if (threat.source == "FEODO_C2") "CRITICAL" else badgeText,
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
                        SeverityBadge(label = badgeText, color = fg, containerColor = bg)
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
                        text = threat.description,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "${threat.vendorOrFamily} • ${threat.dateAdded}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        Text(
                            text = "SHA ${CryptoEngine.shortHash(threat.sha256Fingerprint, 6, 4)}",
                            style = MaterialTheme.typography.labelSmall,
                            color = tokens.emerald,
                        )
                    }
                }
            }
        }
    }
}
