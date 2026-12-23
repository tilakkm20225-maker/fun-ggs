package com.example.ui.screens

import androidx.activity.compose.BackHandler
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
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.NotificationAdd
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.example.data.local.ThreatEntity
import com.example.security.ThreatAnalyzer
import com.example.ui.components.HashCopyRow
import com.example.ui.components.SentinelCard
import com.example.ui.components.SeverityBadge
import com.example.ui.components.severityColors
import com.example.ui.theme.SentinelThemeTokens

@Composable
fun ThreatDetailScreen(
    threat: ThreatEntity,
    onBack: () -> Unit,
    onEscalateAlert: (ThreatEntity) -> Unit,
    onCopied: () -> Unit,
    modifier: Modifier = Modifier,
) {
    BackHandler(onBack = onBack)

    val tokens = SentinelThemeTokens.colors
    val guidelines = remember(threat.id) { ThreatAnalyzer.guidelinesForThreat(threat) }
    val (fg, bg) = severityColors(
        if (threat.knownRansomware) "RANSOMWARE" else threat.severity,
    )

    Column(modifier = modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconButton(
                onClick = onBack,
                modifier = Modifier.testTag("threat_detail_back"),
            ) {
                Icon(
                    Icons.AutoMirrored.Outlined.ArrowBack,
                    contentDescription = "Back to threats",
                )
            }
            Spacer(Modifier.width(4.dp))
            Text(
                text = threat.indicator,
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurface,
                modifier = Modifier.weight(1f),
            )
            SeverityBadge(
                label = if (threat.source == "FEODO_C2") "C2 BOTNET" else if (threat.knownRansomware) "RANSOMWARE" else threat.severity,
                color = fg,
                containerColor = bg,
            )
            Spacer(Modifier.width(8.dp))
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                SentinelCard {
                    Text(
                        text = threat.title,
                        style = MaterialTheme.typography.headlineMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = threat.description,
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        DetailMeta(
                            label = if (threat.source == "FEODO_C2") "Malware Family" else "Vendor",
                            value = threat.vendorOrFamily,
                            modifier = Modifier.weight(1f),
                        )
                        DetailMeta(
                            label = if (threat.source == "FEODO_C2") "Region / ASN" else "Product",
                            value = threat.productOrCountry,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        DetailMeta(label = "Date Observed", value = threat.dateAdded, modifier = Modifier.weight(1f))
                        DetailMeta(label = "Remediation Due", value = threat.dueDate.ifBlank { "ASAP" }, modifier = Modifier.weight(1f))
                    }
                }
            }

            item {
                SentinelCard(borderColor = tokens.amber.copy(alpha = 0.45f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            Icons.Outlined.Security,
                            contentDescription = null,
                            tint = tokens.amber,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = "Required Remediation Action",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = threat.requiredAction,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            item {
                Text(
                    text = "Security Framework Guidelines",
                    style = MaterialTheme.typography.titleLarge,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }

            items(guidelines) { item ->
                SentinelCard {
                    Row(verticalAlignment = Alignment.Top) {
                        Icon(
                            Icons.Outlined.CheckCircle,
                            contentDescription = null,
                            tint = tokens.emerald,
                            modifier = Modifier
                                .padding(top = 2.dp)
                                .size(18.dp),
                        )
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text(
                                text = "${item.framework} • ${item.control}",
                                style = MaterialTheme.typography.labelMedium,
                                color = tokens.cyan,
                            )
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = item.recommendation,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                        }
                    }
                }
            }

            item {
                SentinelCard {
                    Text(
                        text = "Cryptographic Integrity Fingerprint",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "Computed on-device when ingesting from ${threat.source}.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(8.dp))
                    HashCopyRow(
                        label = "Indicator / Payload",
                        value = threat.indicator,
                        onCopied = onCopied,
                    )
                    Spacer(Modifier.height(8.dp))
                    HashCopyRow(
                        label = "SHA-256 Record Hash",
                        value = threat.sha256Fingerprint,
                        onCopied = onCopied,
                    )
                }
            }

            item {
                Button(
                    onClick = { onEscalateAlert(threat) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("escalate_threat_button"),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = tokens.crimson,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Icon(Icons.Outlined.NotificationAdd, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Escalate to Hash-Chained Breach Alert")
                }
                Spacer(Modifier.height(16.dp))
            }
        }
    }
}

@Composable
private fun DetailMeta(
    label: String,
    value: String,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier) {
        Text(
            text = label.uppercase(),
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(2.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}
