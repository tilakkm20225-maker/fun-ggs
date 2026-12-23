package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.BookmarkAdd
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.EnhancedEncryption
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.Key
import androidx.compose.material.icons.outlined.Link
import androidx.compose.material.icons.outlined.LockOpen
import androidx.compose.material.icons.outlined.SwapVert
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.AuditLogEntity
import com.example.security.ChainVerificationReport
import com.example.security.CryptoEngine
import com.example.security.HashAlgorithm
import com.example.ui.CryptoLabState
import com.example.ui.CryptoTool
import com.example.ui.components.HashCopyRow
import com.example.ui.components.SentinelCard
import com.example.ui.components.SeverityBadge
import com.example.ui.components.formatTimestamp
import com.example.ui.components.severityColors
import com.example.ui.theme.SentinelThemeTokens

@Composable
fun CryptoLabScreen(
    state: CryptoLabState,
    auditLogs: List<AuditLogEntity>,
    auditChainReport: ChainVerificationReport?,
    onSelectTool: (CryptoTool) -> Unit,
    onSelectHashAlgorithm: (HashAlgorithm) -> Unit,
    onHashInputChange: (String) -> Unit,
    onExpectedHashChange: (String) -> Unit,
    onHashFilePicked: (Uri) -> Unit,
    onLogHash: () -> Unit,
    onHmacKeyChange: (String) -> Unit,
    onComputeHmac: () -> Unit,
    onCipherModeChange: (Boolean) -> Unit,
    onUseKeystoreChange: (Boolean) -> Unit,
    onCipherInputChange: (String) -> Unit,
    onCipherPassphraseChange: (String) -> Unit,
    onExecuteCipher: () -> Unit,
    onSwapToDecrypt: () -> Unit,
    onVerifyAuditChain: () -> Unit,
    onClearAuditLogs: () -> Unit,
    onCopied: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val tokens = SentinelThemeTokens.colors
    val docPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
        onResult = { uri -> if (uri != null) onHashFilePicked(uri) },
    )

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Glassmorphic Crypto Vault Header Banner
        item {
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(18.dp)),
                shape = RoundedCornerShape(18.dp),
                border = BorderStroke(1.dp, tokens.border),
                color = MaterialTheme.colorScheme.surface,
            ) {
                Box(modifier = Modifier.fillMaxWidth()) {
                    Image(
                        painter = painterResource(id = R.drawable.img_crypto_vault),
                        contentDescription = null,
                        contentScale = ContentScale.Crop,
                        alpha = 0.5f,
                        modifier = Modifier.matchParentSize(),
                    )
                    Box(
                        modifier = Modifier
                            .matchParentSize()
                            .background(
                                Brush.horizontalGradient(
                                    listOf(
                                        MaterialTheme.colorScheme.surface.copy(alpha = 0.94f),
                                        MaterialTheme.colorScheme.surface.copy(alpha = 0.55f),
                                    ),
                                ),
                            ),
                    )
                    Column(modifier = Modifier.padding(18.dp)) {
                        Text(
                            text = "CRYPTOGRAPHY & INTEGRITY",
                            style = MaterialTheme.typography.labelSmall,
                            color = tokens.cyan,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "Hash & Cipher Lab",
                            style = MaterialTheme.typography.headlineLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "SHA-256/512 digests, constant-time verification, HMAC-SHA256, and AES-256-GCM authenticated encryption.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }

        // Segmented Tool Selector
        item {
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                CryptoTool.entries.forEachIndexed { index, tool ->
                    SegmentedButton(
                        selected = state.activeTool == tool,
                        onClick = { onSelectTool(tool) },
                        shape = SegmentedButtonDefaults.itemShape(index, CryptoTool.entries.size),
                        modifier = Modifier.testTag("crypto_tab_${tool.name.lowercase()}"),
                    ) {
                        Text(tool.label, maxLines = 1)
                    }
                }
            }
        }

        when (state.activeTool) {
            CryptoTool.HASH -> {
                item {
                    SentinelCard {
                        Text(
                            text = "Cryptographic Hash Generator",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Spacer(Modifier.height(6.dp))
                        LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            items(HashAlgorithm.entries) { alg ->
                                FilterChip(
                                    selected = state.hashAlgorithm == alg,
                                    onClick = { onSelectHashAlgorithm(alg) },
                                    label = { Text(alg.displayName) },
                                    modifier = Modifier.testTag("hash_alg_${alg.name.lowercase()}"),
                                )
                            }
                        }
                        Spacer(Modifier.height(4.dp))
                        SeverityBadge(
                            label = if (state.hashAlgorithm.recommended) {
                                "RECOMMENDED • ${state.hashAlgorithm.bitLength}-BIT"
                            } else {
                                "LEGACY / DEPRECATED • ${state.hashAlgorithm.bitLength}-BIT"
                            },
                            color = if (state.hashAlgorithm.recommended) tokens.emerald else tokens.amber,
                            containerColor = if (state.hashAlgorithm.recommended) tokens.emeraldContainer else tokens.amberContainer,
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = state.hashAlgorithm.securityNote,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.height(10.dp))
                        OutlinedTextField(
                            value = state.hashInput,
                            onValueChange = onHashInputChange,
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("hash_input_field"),
                            label = { Text("Payload text to hash") },
                            minLines = 2,
                            maxLines = 4,
                        )
                        Spacer(Modifier.height(10.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                onClick = { docPicker.launch(arrayOf("*/*")) },
                                enabled = !state.isHashingFile,
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("hash_file_button"),
                                border = BorderStroke(1.dp, tokens.border),
                            ) {
                                if (state.isHashingFile) {
                                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                                } else {
                                    Icon(Icons.Outlined.FolderOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                                }
                                Spacer(Modifier.width(6.dp))
                                Text("Hash File", maxLines = 1)
                            }
                            Button(
                                onClick = onLogHash,
                                enabled = state.hashOutput.isNotEmpty(),
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("hash_log_button"),
                            ) {
                                Icon(Icons.Outlined.BookmarkAdd, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Log Digest", maxLines = 1)
                            }
                        }

                        if (state.hashOutput.isNotEmpty()) {
                            Spacer(Modifier.height(12.dp))
                            HashCopyRow(
                                label = if (state.hashedFileName != null) {
                                    "${state.hashAlgorithm.displayName} • ${state.hashedFileName}"
                                } else {
                                    "${state.hashAlgorithm.displayName} Digest"
                                },
                                value = state.hashOutput,
                                onCopied = onCopied,
                            )
                        }
                    }
                }

                // Constant-time Digest Verifier
                item {
                    SentinelCard {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Outlined.Fingerprint, contentDescription = null, tint = tokens.cyan, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = "Constant-Time Digest Verifier",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                        OutlinedTextField(
                            value = state.verifyExpectedHash,
                            onValueChange = onExpectedHashChange,
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("verify_hash_input"),
                            label = { Text("Paste expected hex digest") },
                            singleLine = true,
                        )
                        state.verifyMatch?.let { matched ->
                            Spacer(Modifier.height(10.dp))
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    if (matched) Icons.Outlined.CheckCircle else Icons.Outlined.ErrorOutline,
                                    contentDescription = null,
                                    tint = if (matched) tokens.emerald else tokens.crimson,
                                    modifier = Modifier.size(20.dp),
                                )
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    text = if (matched) {
                                        "INTEGRITY VERIFIED — MessageDigest.isEqual() match"
                                    } else {
                                        "MISMATCH — Data modified or wrong algorithm"
                                    },
                                    style = MaterialTheme.typography.labelMedium,
                                    color = if (matched) tokens.emerald else tokens.crimson,
                                )
                            }
                        }
                    }
                }

                // HMAC-SHA256 Authentication Code
                item {
                    SentinelCard {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Outlined.Key, contentDescription = null, tint = tokens.emerald, modifier = Modifier.size(20.dp))
                            Spacer(Modifier.width(8.dp))
                            Text(
                                text = "HMAC-SHA256 Authenticator",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = "Signs the payload text above using a shared secret key.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Spacer(Modifier.height(8.dp))
                        OutlinedTextField(
                            value = state.hmacKey,
                            onValueChange = onHmacKeyChange,
                            modifier = Modifier.fillMaxWidth(),
                            label = { Text("HMAC Secret Key") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                        )
                        Spacer(Modifier.height(8.dp))
                        OutlinedButton(
                            onClick = onComputeHmac,
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("compute_hmac_button"),
                            border = BorderStroke(1.dp, tokens.border),
                        ) {
                            Text("Generate HMAC-SHA256 Tag")
                        }
                        if (state.hmacOutput.isNotEmpty()) {
                            Spacer(Modifier.height(8.dp))
                            HashCopyRow(
                                label = "HMAC-SHA256 Tag",
                                value = state.hmacOutput,
                                onCopied = onCopied,
                            )
                        }
                    }
                }
            }

            CryptoTool.CIPHER -> {
                item {
                    SentinelCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            FilterChip(
                                selected = state.cipherModeEncrypt,
                                onClick = { onCipherModeChange(true) },
                                label = { Text("Encrypt") },
                                leadingIcon = {
                                    Icon(Icons.Outlined.EnhancedEncryption, contentDescription = null, modifier = Modifier.size(16.dp))
                                },
                                modifier = Modifier.testTag("cipher_mode_encrypt"),
                            )
                            FilterChip(
                                selected = !state.cipherModeEncrypt,
                                onClick = { onCipherModeChange(false) },
                                label = { Text("Decrypt & Verify") },
                                leadingIcon = {
                                    Icon(Icons.Outlined.LockOpen, contentDescription = null, modifier = Modifier.size(16.dp))
                                },
                                modifier = Modifier.testTag("cipher_mode_decrypt"),
                            )
                        }
                        Spacer(Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Hardware-backed Android Keystore",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Text(
                                    text = if (state.useKeystore) {
                                        "Uses device-bound AES-256 key (no passphrase)"
                                    } else {
                                        "Uses PBKDF2-HMAC-SHA256 (120,000 iterations + salt)"
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Switch(
                                checked = state.useKeystore,
                                onCheckedChange = onUseKeystoreChange,
                                modifier = Modifier.testTag("cipher_keystore_switch"),
                            )
                        }
                        Spacer(Modifier.height(10.dp))
                        OutlinedTextField(
                            value = state.cipherInput,
                            onValueChange = onCipherInputChange,
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("cipher_input_field"),
                            label = {
                                Text(if (state.cipherModeEncrypt) "Plaintext message" else "SN1 encrypted envelope")
                            },
                            minLines = 3,
                            maxLines = 5,
                        )
                        if (!state.useKeystore) {
                            Spacer(Modifier.height(8.dp))
                            OutlinedTextField(
                                value = state.cipherPassphrase,
                                onValueChange = onCipherPassphraseChange,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .testTag("cipher_passphrase_field"),
                                label = { Text("Passphrase (12+ chars recommended)") },
                                visualTransformation = PasswordVisualTransformation(),
                                singleLine = true,
                            )
                        }
                        Spacer(Modifier.height(10.dp))
                        Button(
                            onClick = onExecuteCipher,
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("cipher_execute_button"),
                        ) {
                            Icon(
                                if (state.cipherModeEncrypt) Icons.Outlined.EnhancedEncryption else Icons.Outlined.LockOpen,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(Modifier.width(8.dp))
                            Text(if (state.cipherModeEncrypt) "Encrypt with AES-256-GCM" else "Decrypt & Verify GCM Tag")
                        }

                        state.cipherError?.let { err ->
                            Spacer(Modifier.height(10.dp))
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = tokens.crimsonContainer,
                                border = BorderStroke(1.dp, tokens.crimson.copy(alpha = 0.5f)),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = err,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = tokens.crimson,
                                    modifier = Modifier.padding(12.dp),
                                )
                            }
                        }

                        if (state.cipherOutput.isNotEmpty()) {
                            Spacer(Modifier.height(12.dp))
                            HashCopyRow(
                                label = if (state.cipherModeEncrypt) "AES-256-GCM Authenticated Envelope" else "Recovered Plaintext",
                                value = state.cipherOutput,
                                onCopied = onCopied,
                            )
                            if (state.cipherModeEncrypt) {
                                Spacer(Modifier.height(8.dp))
                                OutlinedButton(
                                    onClick = onSwapToDecrypt,
                                    modifier = Modifier.fillMaxWidth(),
                                    border = BorderStroke(1.dp, tokens.border),
                                ) {
                                    Icon(Icons.Outlined.SwapVert, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Test Decrypt & Tag Verification")
                                }
                            }
                        }
                    }
                }
            }

            CryptoTool.AUDIT -> {
                item {
                    val valid = auditChainReport?.valid != false
                    val accent = if (valid) tokens.emerald else tokens.crimson
                    SentinelCard(borderColor = accent.copy(alpha = 0.5f)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(
                                modifier = Modifier.weight(1f),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(Icons.Outlined.VerifiedUser, contentDescription = null, tint = accent, modifier = Modifier.size(22.dp))
                                Spacer(Modifier.width(10.dp))
                                Column {
                                    Text(
                                        text = if (valid) "Crypto Audit Chain Intact" else "Chain Integrity Broken",
                                        style = MaterialTheme.typography.titleSmall,
                                        color = MaterialTheme.colorScheme.onSurface,
                                    )
                                    Text(
                                        text = "${auditChainReport?.totalEntries ?: auditLogs.size} linked entries • Head ${CryptoEngine.shortHash(auditChainReport?.headHash ?: CryptoEngine.GENESIS_HASH, 6, 4)}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = accent,
                                    )
                                }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedButton(
                                    onClick = onVerifyAuditChain,
                                    border = BorderStroke(1.dp, accent.copy(alpha = 0.5f)),
                                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                                ) { Text("Verify", color = accent) }
                                if (auditLogs.isNotEmpty()) {
                                    OutlinedButton(
                                        onClick = onClearAuditLogs,
                                        border = BorderStroke(1.dp, tokens.borderSubtle),
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                                    ) { Text("Clear") }
                                }
                            }
                        }
                    }
                }

                if (auditLogs.isEmpty()) {
                    item {
                        SentinelCard {
                            Text(
                                text = "No audit events recorded yet. Run a hash, encryption, IOC scan, or feed sync to populate the hash-chained ledger.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                } else {
                    items(auditLogs, key = { it.id }) { log ->
                        val (fg, bg) = severityColors(log.status)
                        SentinelCard {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = log.operation,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = tokens.cyan,
                                )
                                SeverityBadge(label = log.status, color = fg, containerColor = bg)
                            }
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = log.summary,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Spacer(Modifier.height(6.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(Icons.Outlined.Link, contentDescription = null, tint = tokens.emerald, modifier = Modifier.size(14.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text(
                                        text = "${CryptoEngine.shortHash(log.prevHash, 4, 4)} → ${CryptoEngine.shortHash(log.entryHash, 6, 4)}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = tokens.emerald,
                                    )
                                }
                                Text(
                                    text = formatTimestamp(log.timestamp),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        }

        // Security Guidelines Reference Card
        item {
            SentinelCard {
                Text(
                    text = "Cryptography Guidelines (NIST / OWASP)",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Spacer(Modifier.height(6.dp))
                GuidelineLine("Hashing", "Use SHA-256 or SHA-512 for integrity checks; avoid MD5 and SHA-1 for security decisions.")
                GuidelineLine("Encryption", "Always prefer AEAD modes like AES-256-GCM with unique random 96-bit IVs per message.")
                GuidelineLine("Key Derivation", "Stretch user passphrases via PBKDF2-HMAC-SHA256 (120k+ iterations) with random 128-bit salts.")
                GuidelineLine("Verification", "Compare digests using constant-time equality (MessageDigest.isEqual) to prevent timing leaks.")
            }
            Spacer(Modifier.height(10.dp))
        }
    }
}

@Composable
private fun GuidelineLine(title: String, detail: String) {
    Row(modifier = Modifier.padding(vertical = 3.dp)) {
        Text(
            text = "$title: ",
            style = MaterialTheme.typography.labelSmall,
            color = SentinelThemeTokens.colors.cyan,
        )
        Text(
            text = detail,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
