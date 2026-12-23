package com.example.security

import com.example.data.local.ThreatEntity
import java.net.URI

data class GuidelineItem(
    val framework: String, // "NIST CSF", "OWASP", "CIS"
    val control: String,
    val recommendation: String,
)

data class IocAnalysisResult(
    val input: String,
    val detectedType: String, // "URL", "IPv4", "CVE", "HASH", "DOMAIN", "TEXT"
    val riskScore: Int, // 0..100
    val verdict: String, // "MALICIOUS", "SUSPICIOUS", "LOW RISK"
    val sha256: String,
    val findings: List<String>,
    val guidelines: List<GuidelineItem>,
    val matchedThreatId: String? = null,
)

object ThreatAnalyzer {
    private val ipv4Regex = Regex("""^(\d{1,3}\.){3}\d{1,3}(:\d{1,5})?$""")
    private val cveRegex = Regex("""^CVE-\d{4}-\d{4,}$""", RegexOption.IGNORE_CASE)
    private val hexHashRegex = Regex("""^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$|^[a-fA-F0-9]{128}$""")
    private val domainRegex = Regex("""^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$""")

    private val riskyPorts = setOf(21, 22, 23, 445, 1433, 3306, 3389, 4444, 5900, 6667, 8080, 9001)
    private val suspiciousExtensions = listOf(".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".apk", ".zip", ".hta")
    private val phishingKeywords = listOf(
        "login", "verify", "update-security", "account-locked", "wallet", "seed", "signin", "suspended", "urgent", "reset-password",
    )

    fun analyzeIndicator(rawInput: String, knownThreats: List<ThreatEntity>): IocAnalysisResult {
        val input = rawInput.trim()
        val digest = CryptoEngine.hashText(input, HashAlgorithm.SHA_256)
        val findings = mutableListOf<String>()
        var score = 5
        var matchedThreatId: String? = null

        val type = when {
            cveRegex.matches(input) -> "CVE"
            ipv4Regex.matches(input) -> "IPv4"
            hexHashRegex.matches(input) -> "HASH"
            input.startsWith("http://", ignoreCase = true) || input.startsWith("https://", ignoreCase = true) || input.contains("://") -> "URL"
            domainRegex.matches(input) -> "DOMAIN"
            else -> "TEXT"
        }

        // Cross-check against live cached CISA KEV & Feodo Tracker C2 threats
        val normalized = input.lowercase()
        val match = knownThreats.firstOrNull { threat ->
            val ind = threat.indicator.lowercase()
            ind == normalized || ind.substringBefore(":") == normalized.substringBefore(":") ||
                (type == "URL" && normalized.contains(ind.substringBefore(":")) && ind.substringBefore(":").length > 5)
        }
        if (match != null) {
            matchedThreatId = match.id
            score = if (match.knownRansomware || match.source == "FEODO_C2") 96 else 85
            findings.add("EXACT INTEL MATCH: ${match.indicator} (${match.source}) — ${match.vendorOrFamily}")
            if (match.knownRansomware) {
                findings.add("Associated with known ransomware campaigns.")
            }
        }

        when (type) {
            "URL" -> {
                val parsed = runCatching { URI(input) }.getOrNull()
                val scheme = parsed?.scheme?.lowercase() ?: input.substringBefore("://").lowercase()
                val host = parsed?.host?.lowercase() ?: ""
                val port = parsed?.port ?: -1
                val path = parsed?.path?.lowercase() ?: ""

                if (scheme == "http" || scheme == "ftp" || scheme == "telnet") {
                    score += 32
                    findings.add("Insecure cleartext scheme ($scheme://) exposes credentials and traffic to MITM interception.")
                } else if (scheme == "https") {
                    findings.add("Encrypted HTTPS scheme detected; verify TLS 1.3 certificate chain.")
                }
                if (host.matches(Regex("""^(\d{1,3}\.){3}\d{1,3}$"""))) {
                    score += 30
                    findings.add("URL connects directly to a raw IPv4 address instead of a verified domain.")
                }
                if (host.contains("xn--")) {
                    score += 35
                    findings.add("Punycode/IDN homograph encoding (xn--) detected — high phishing spoofing risk.")
                }
                if (port > 0 && port in riskyPorts) {
                    score += 22
                    findings.add("Non-standard or commonly abused port ($port) specified in URL.")
                }
                if (suspiciousExtensions.any { path.endsWith(it) }) {
                    score += 28
                    findings.add("Executable or archive payload extension detected in URL path.")
                }
                if (input.contains("@")) {
                    score += 25
                    findings.add("'@' authority confusion token present in URL.")
                }
                if (phishingKeywords.count { normalized.contains(it) } >= 1) {
                    score += 18
                    findings.add("Credential/account urgency keywords present in indicator.")
                }
            }

            "IPv4" -> {
                val ip = input.substringBefore(":")
                val port = input.substringAfter(":", "").toIntOrNull()
                val octets = ip.split(".").mapNotNull { it.toIntOrNull() }
                val invalid = octets.size != 4 || octets.any { it !in 0..255 }
                if (invalid) {
                    findings.add("Malformed IPv4 octet range detected.")
                    score += 10
                } else {
                    val isPrivate = octets[0] == 10 ||
                        (octets[0] == 172 && octets[1] in 16..31) ||
                        (octets[0] == 192 && octets[1] == 168) ||
                        octets[0] == 127
                    if (isPrivate) {
                        findings.add("RFC 1918 private/loopback address — verify internal firewall segmentation.")
                    } else {
                        findings.add("Public routable IPv4 checked against cached Feodo C2 botnet list.")
                    }
                    if (port != null && port in riskyPorts) {
                        score += 24
                        findings.add("Exposed administrative or C2-associated port ($port).")
                    }
                }
            }

            "CVE" -> {
                if (match == null) {
                    score = 35
                    findings.add("Not found in the latest ${knownThreats.count { it.source == "CISA_KEV" }} cached CISA KEV entries; verify against NVD.")
                }
            }

            "HASH" -> {
                when (input.length) {
                    32 -> {
                        score += 20
                        findings.add("MD5 hash format (128-bit) — cryptographically broken for collision resistance.")
                    }
                    40 -> {
                        score += 15
                        findings.add("SHA-1 hash format (160-bit) — deprecated; migrate to SHA-256 or SHA-512.")
                    }
                    64 -> findings.add("SHA-256 digest format (256-bit) — NIST compliant.")
                    128 -> findings.add("SHA-512 digest format (512-bit) — high assurance.")
                }
            }

            "DOMAIN" -> {
                if (input.contains("xn--")) {
                    score += 35
                    findings.add("Punycode domain detected — check for homograph impersonation.")
                }
                if (input.count { it == '.' } >= 4) {
                    score += 16
                    findings.add("Deeply nested subdomain chain commonly used in phishing infrastructure.")
                }
                if (phishingKeywords.any { normalized.contains(it) }) {
                    score += 16
                    findings.add("Domain contains high-risk authentication keyword.")
                }
            }

            else -> {
                findings.add("SHA-256 fingerprint generated for generic payload text.")
            }
        }

        if (findings.isEmpty()) {
            findings.add("No immediate heuristic anomalies matched cached rules.")
        }

        val clampedScore = score.coerceIn(0, 100)
        val verdict = when {
            clampedScore >= 70 -> "MALICIOUS"
            clampedScore >= 35 -> "SUSPICIOUS"
            else -> "LOW RISK"
        }

        val guidelines = when {
            matchedThreatId != null && match?.source == "FEODO_C2" -> listOf(
                GuidelineItem("NIST CSF", "DE.CM-1", "Block outbound egress traffic to this C2 IP at perimeter firewall and DNS sinkhole."),
                GuidelineItem("NIST CSF", "RS.MI-1", "Isolate any host initiating beacons on the indicated port and collect forensic memory."),
                GuidelineItem("OWASP", "A09:2021", "Log immutable SHA-256 chained alert records for incident response auditing."),
            )
            clampedScore >= 70 -> listOf(
                GuidelineItem("NIST CSF", "PR.IP-12", "Prioritize emergency patching or virtual mitigation before the CISA due date."),
                GuidelineItem("OWASP", "A06:2021", "Inventory all affected components and verify software supply-chain integrity hashes."),
                GuidelineItem("CIS", "Control 7", "Run authenticated vulnerability scans to confirm exploit path closure."),
            )
            else -> listOf(
                GuidelineItem("NIST CSF", "PR.DS-2", "Enforce TLS 1.3 and certificate pinning for data in transit."),
                GuidelineItem("OWASP", "A02:2021", "Use SHA-256+ and AES-256-GCM; eliminate MD5, SHA-1, and cleartext HTTP."),
            )
        }

        return IocAnalysisResult(
            input = input,
            detectedType = type,
            riskScore = clampedScore,
            verdict = verdict,
            sha256 = digest,
            findings = findings,
            guidelines = guidelines,
            matchedThreatId = matchedThreatId,
        )
    }

    fun guidelinesForThreat(threat: ThreatEntity): List<GuidelineItem> {
        return if (threat.source == "FEODO_C2") {
            listOf(
                GuidelineItem("NIST CSF", "DE.CM-4", "Monitor DNS and NetFlow logs for repeated beaconing to ${threat.indicator}."),
                GuidelineItem("NIST CSF", "PR.AC-5", "Apply strict egress firewall allow-listing and block known ${threat.vendorOrFamily} C2 endpoints."),
                GuidelineItem("CIS", "Control 13", "Enable TLS inspection / JA3 fingerprinting on outbound proxy gateways."),
                GuidelineItem("OWASP", "A09:2021", "Preserve tamper-evident SHA-256 chained logs for SOC triage and chain-of-custody."),
            )
        } else {
            val base = mutableListOf(
                GuidelineItem("NIST CSF", "PR.IP-12", threat.requiredAction.ifBlank { "Apply vendor security patch immediately." }),
                GuidelineItem("OWASP", "A06:2021", "Audit all deployments of ${threat.vendorOrFamily} ${threat.productOrCountry} and pin patched versions."),
                GuidelineItem("CIS", "Control 7", "Verify remediation completion before the CISA deadline (${threat.dueDate.ifBlank { "ASAP" }})."),
            )
            if (threat.knownRansomware) {
                base.add(
                    GuidelineItem("NIST CSF", "RC.RP-1", "Known ransomware campaign use: verify immutable offline backups and isolate exposed services."),
                )
            }
            if (threat.cwes.isNotBlank()) {
                base.add(
                    GuidelineItem("CWE Mapping", threat.cwes, "Add regression tests and input validation targeting this weakness class."),
                )
            }
            base
        }
    }
}
