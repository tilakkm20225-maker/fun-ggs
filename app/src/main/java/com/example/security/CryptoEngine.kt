package com.example.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.InputStream
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

enum class HashAlgorithm(
    val displayName: String,
    val jcaName: String,
    val bitLength: Int,
    val recommended: Boolean,
    val securityNote: String,
) {
    SHA_256(
        displayName = "SHA-256",
        jcaName = "SHA-256",
        bitLength = 256,
        recommended = true,
        securityNote = "NIST recommended default for integrity & signatures",
    ),
    SHA_512(
        displayName = "SHA-512",
        jcaName = "SHA-512",
        bitLength = 512,
        recommended = true,
        securityNote = "High-margin cryptographic digest (64-bit optimized)",
    ),
    SHA_384(
        displayName = "SHA-384",
        jcaName = "SHA-384",
        bitLength = 384,
        recommended = true,
        securityNote = "CNSA / TLS 1.3 high-assurance digest",
    ),
    SHA_1(
        displayName = "SHA-1",
        jcaName = "SHA-1",
        bitLength = 160,
        recommended = false,
        securityNote = "Deprecated — vulnerable to collision attacks (SHAttered)",
    ),
    MD5(
        displayName = "MD5",
        jcaName = "MD5",
        bitLength = 128,
        recommended = false,
        securityNote = "Broken — legacy checksums only, never for security",
    ),
}

sealed interface CryptoResult<out T> {
    data class Success<T>(val value: T) : CryptoResult<T>
    data class Failure(val message: String) : CryptoResult<Nothing>
}

data class ChainVerificationReport(
    val totalEntries: Int,
    val valid: Boolean,
    val brokenAtIndex: Int?,
    val headHash: String,
    val checkedAt: Long = System.currentTimeMillis(),
)

object CryptoEngine {
    const val GENESIS_HASH = "0000000000000000000000000000000000000000000000000000000000000000"

    private const val AES_TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128
    private const val GCM_IV_BYTES = 12
    private const val PBKDF2_SALT_BYTES = 16
    private const val PBKDF2_ITERATIONS = 120_000
    private const val KEY_SIZE_BITS = 256
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEYSTORE_ALIAS = "sentinelnet_vault_aes256_v1"

    private val secureRandom = SecureRandom()

    fun hashText(input: String, algorithm: HashAlgorithm = HashAlgorithm.SHA_256): String {
        val digest = MessageDigest.getInstance(algorithm.jcaName)
        return digest.digest(input.toByteArray(Charsets.UTF_8)).toHexString()
    }

    fun hashBytes(input: ByteArray, algorithm: HashAlgorithm = HashAlgorithm.SHA_256): String {
        val digest = MessageDigest.getInstance(algorithm.jcaName)
        return digest.digest(input).toHexString()
    }

    fun hashStream(stream: InputStream, algorithm: HashAlgorithm = HashAlgorithm.SHA_256): String {
        val digest = MessageDigest.getInstance(algorithm.jcaName)
        val buffer = ByteArray(8192)
        stream.use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().toHexString()
    }

    /**
     * Constant-time hash verification to defend against timing side-channel attacks.
     */
    fun verifyDigestConstantTime(computedHex: String, expectedHex: String): Boolean {
        val a = computedHex.trim().lowercase().toByteArray(Charsets.US_ASCII)
        val b = expectedHex.trim().lowercase().toByteArray(Charsets.US_ASCII)
        if (a.isEmpty() || b.isEmpty()) return false
        return MessageDigest.isEqual(a, b)
    }

    fun computeHmacSha256(message: String, secretKey: String): CryptoResult<String> {
        if (secretKey.isBlank()) {
            return CryptoResult.Failure("HMAC key cannot be empty")
        }
        return try {
            val mac = Mac.getInstance("HmacSHA256")
            val keySpec = SecretKeySpec(secretKey.toByteArray(Charsets.UTF_8), "HmacSHA256")
            mac.init(keySpec)
            val result = mac.doFinal(message.toByteArray(Charsets.UTF_8))
            CryptoResult.Success(result.toHexString())
        } catch (e: Exception) {
            CryptoResult.Failure(e.message ?: "HMAC calculation failed")
        }
    }

    /**
     * Encrypts plaintext with AES-256-GCM using a key derived from passphrase via PBKDF2-HMAC-SHA256.
     * Envelope format: SN1:PBKDF2:<saltB64>:<ivB64>:<cipherAndTagB64>
     */
    fun encryptWithPassphrase(plaintext: String, passphrase: String): CryptoResult<String> {
        if (plaintext.isEmpty()) return CryptoResult.Failure("Enter plaintext to encrypt")
        if (passphrase.length < 6) {
            return CryptoResult.Failure("Use a passphrase of at least 6 characters (12+ recommended)")
        }
        return try {
            val salt = ByteArray(PBKDF2_SALT_BYTES).also { secureRandom.nextBytes(it) }
            val iv = ByteArray(GCM_IV_BYTES).also { secureRandom.nextBytes(it) }
            val key = deriveAesKey(passphrase, salt)

            val cipher = Cipher.getInstance(AES_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))

            val envelope = listOf(
                "SN1",
                "PBKDF2",
                salt.toB64(),
                iv.toB64(),
                ciphertext.toB64(),
            ).joinToString(":")
            CryptoResult.Success(envelope)
        } catch (e: Exception) {
            CryptoResult.Failure(e.message ?: "AES-256-GCM encryption failed")
        }
    }

    /**
     * Decrypts an SN1:PBKDF2 envelope and verifies the 128-bit GCM authentication tag.
     */
    fun decryptWithPassphrase(envelope: String, passphrase: String): CryptoResult<String> {
        if (envelope.isBlank()) return CryptoResult.Failure("Paste an encrypted SN1 envelope")
        if (passphrase.isEmpty()) return CryptoResult.Failure("Enter the passphrase used for encryption")
        return try {
            val parts = envelope.trim().split(":")
            if (parts.size != 5 || parts[0] != "SN1" || parts[1] != "PBKDF2") {
                return CryptoResult.Failure("Invalid envelope format — expected SN1:PBKDF2:salt:iv:ciphertext")
            }
            val salt = parts[2].fromB64()
            val iv = parts[3].fromB64()
            val ciphertext = parts[4].fromB64()
            val key = deriveAesKey(passphrase, salt)

            val cipher = Cipher.getInstance(AES_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            val plainBytes = cipher.doFinal(ciphertext)
            CryptoResult.Success(String(plainBytes, Charsets.UTF_8))
        } catch (_: AEADBadTagException) {
            CryptoResult.Failure("Authentication failed — wrong passphrase or ciphertext was tampered")
        } catch (e: Exception) {
            CryptoResult.Failure(e.message ?: "Decryption failed")
        }
    }

    /**
     * Encrypts plaintext using a hardware-backed (TEE/StrongBox when available) Android Keystore AES-256-GCM key.
     * Envelope format: SN1:KS:<ivB64>:<cipherAndTagB64>
     */
    fun encryptWithKeystore(plaintext: String): CryptoResult<String> {
        if (plaintext.isEmpty()) return CryptoResult.Failure("Enter plaintext to encrypt")
        return try {
            val key = getOrCreateKeystoreKey()
            val cipher = Cipher.getInstance(AES_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
            val envelope = listOf(
                "SN1",
                "KS",
                cipher.iv.toB64(),
                ciphertext.toB64(),
            ).joinToString(":")
            CryptoResult.Success(envelope)
        } catch (e: Exception) {
            CryptoResult.Failure(e.message ?: "Keystore encryption failed")
        }
    }

    fun decryptWithKeystore(envelope: String): CryptoResult<String> {
        if (envelope.isBlank()) return CryptoResult.Failure("Paste an SN1:KS envelope")
        return try {
            val parts = envelope.trim().split(":")
            if (parts.size != 4 || parts[0] != "SN1" || parts[1] != "KS") {
                return CryptoResult.Failure("Invalid envelope format — expected SN1:KS:iv:ciphertext")
            }
            val iv = parts[2].fromB64()
            val ciphertext = parts[3].fromB64()
            val key = getOrCreateKeystoreKey()
            val cipher = Cipher.getInstance(AES_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            val plainBytes = cipher.doFinal(ciphertext)
            CryptoResult.Success(String(plainBytes, Charsets.UTF_8))
        } catch (_: AEADBadTagException) {
            CryptoResult.Failure("GCM tag mismatch — ciphertext tampered or wrong device key")
        } catch (e: Exception) {
            CryptoResult.Failure(e.message ?: "Keystore decryption failed")
        }
    }

    fun computeChainHash(prevHash: String, vararg fields: String): String {
        val payload = buildString {
            append(prevHash)
            for (field in fields) {
                append('|')
                append(field.length)
                append(':')
                append(field)
            }
        }
        return hashText(payload, HashAlgorithm.SHA_256)
    }

    fun verifyChain(
        entries: List<Triple<String, String, Array<String>>>,
    ): ChainVerificationReport {
        var expectedPrev = GENESIS_HASH
        entries.forEachIndexed { index, (storedPrev, storedHash, fields) ->
            if (storedPrev != expectedPrev) {
                return ChainVerificationReport(
                    totalEntries = entries.size,
                    valid = false,
                    brokenAtIndex = index,
                    headHash = storedHash,
                )
            }
            val recomputed = computeChainHash(storedPrev, *fields)
            if (!verifyDigestConstantTime(recomputed, storedHash)) {
                return ChainVerificationReport(
                    totalEntries = entries.size,
                    valid = false,
                    brokenAtIndex = index,
                    headHash = storedHash,
                )
            }
            expectedPrev = storedHash
        }
        return ChainVerificationReport(
            totalEntries = entries.size,
            valid = true,
            brokenAtIndex = null,
            headHash = expectedPrev,
        )
    }

    fun shortHash(hash: String, head: Int = 8, tail: Int = 6): String {
        if (hash.length <= head + tail + 2) return hash
        return "${hash.take(head)}…${hash.takeLast(tail)}"
    }

    private fun deriveAesKey(passphrase: String, salt: ByteArray): SecretKey {
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val spec = PBEKeySpec(passphrase.toCharArray(), salt, PBKDF2_ITERATIONS, KEY_SIZE_BITS)
        val raw = factory.generateSecret(spec).encoded
        spec.clearPassword()
        return SecretKeySpec(raw, "AES")
    }

    private fun getOrCreateKeystoreKey(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = keyStore.getKey(KEYSTORE_ALIAS, null)
        if (existing is SecretKey) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEYSTORE_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(KEY_SIZE_BITS)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private fun ByteArray.toHexString(): String {
        val chars = CharArray(size * 2)
        val hex = "0123456789abcdef"
        for (i in indices) {
            val v = this[i].toInt() and 0xFF
            chars[i * 2] = hex[v ushr 4]
            chars[i * 2 + 1] = hex[v and 0x0F]
        }
        return String(chars)
    }

    private fun ByteArray.toB64(): String = Base64.encodeToString(this, Base64.NO_WRAP)
    private fun String.fromB64(): ByteArray = Base64.decode(this, Base64.NO_WRAP)
}
