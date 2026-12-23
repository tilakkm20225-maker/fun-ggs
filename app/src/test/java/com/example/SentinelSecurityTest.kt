package com.example

import com.example.data.local.ThreatEntity
import com.example.security.CryptoEngine
import com.example.security.CryptoResult
import com.example.security.HashAlgorithm
import com.example.security.ThreatAnalyzer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

@RunWith(RobolectricTestRunner::class)
class SentinelSecurityTest {

    @Test
    fun sha256MatchesKnownVector() {
        val digest = CryptoEngine.hashText("abc", HashAlgorithm.SHA_256)
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            digest,
        )
        assertTrue(CryptoEngine.verifyDigestConstantTime(digest, digest.uppercase()))
        assertFalse(CryptoEngine.verifyDigestConstantTime(digest, "0".repeat(64)))
    }

    @Test
    fun aesGcmPassphraseRoundTripAndTamperRejection() {
        val secret = "SentinelNet breach telemetry payload #42"
        val passphrase = "StrongSOCPassphrase!2026"

        val enc = CryptoEngine.encryptWithPassphrase(secret, passphrase)
        assertTrue(enc is CryptoResult.Success)
        val envelope = (enc as CryptoResult.Success).value
        assertTrue(envelope.startsWith("SN1:PBKDF2:"))

        val dec = CryptoEngine.decryptWithPassphrase(envelope, passphrase)
        assertTrue(dec is CryptoResult.Success)
        assertEquals(secret, (dec as CryptoResult.Success).value)

        // Wrong passphrase must fail GCM authentication
        val wrong = CryptoEngine.decryptWithPassphrase(envelope, "WrongPassword!99")
        assertTrue(wrong is CryptoResult.Failure)

        // Tampered ciphertext byte must fail GCM tag verification
        val parts = envelope.split(":").toMutableList()
        val last = parts[4]
        val flipped = if (last[0] == 'A') 'B' else 'A'
        parts[4] = flipped + last.drop(1)
        val tampered = CryptoEngine.decryptWithPassphrase(parts.joinToString(":"), passphrase)
        assertTrue(tampered is CryptoResult.Failure)
    }

    @Test
    fun hashChainDetectsTampering() {
        val h1 = CryptoEngine.computeChainHash(CryptoEngine.GENESIS_HASH, "100", "HIGH", "Alert 1")
        val h2 = CryptoEngine.computeChainHash(h1, "200", "CRITICAL", "Alert 2")

        val valid = CryptoEngine.verifyChain(
            listOf(
                Triple(CryptoEngine.GENESIS_HASH, h1, arrayOf("100", "HIGH", "Alert 1")),
                Triple(h1, h2, arrayOf("200", "CRITICAL", "Alert 2")),
            ),
        )
        assertTrue(valid.valid)
        assertEquals(2, valid.totalEntries)

        val broken = CryptoEngine.verifyChain(
            listOf(
                Triple(CryptoEngine.GENESIS_HASH, h1, arrayOf("100", "LOW", "Alert 1")),
                Triple(h1, h2, arrayOf("200", "CRITICAL", "Alert 2")),
            ),
        )
        assertFalse(broken.valid)
        assertEquals(0, broken.brokenAtIndex)
    }

    @Test
    fun analyzerFlagsRiskyUrlAndKnownC2() {
        val c2 = ThreatEntity(
            id = "C2_198.51.100.50_4444",
            source = "FEODO_C2",
            indicator = "198.51.100.50:4444",
            title = "QakBot C2",
            vendorOrFamily = "QakBot",
            productOrCountry = "US",
            description = "Active C2",
            requiredAction = "Block IP",
            dateAdded = "2026-12-20",
            dueDate = "IMMEDIATE",
            severity = "CRITICAL",
            knownRansomware = true,
            cwes = "C2-BEACON",
            sha256Fingerprint = "abc",
            fetchedAt = 1L,
        )
        val matchResult = ThreatAnalyzer.analyzeIndicator("http://198.51.100.50:4444/payload.exe", listOf(c2))
        assertEquals("MALICIOUS", matchResult.verdict)
        assertEquals(c2.id, matchResult.matchedThreatId)
        assertTrue(matchResult.riskScore >= 90)
    }
}
