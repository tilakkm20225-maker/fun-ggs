package com.example.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "threats")
data class ThreatEntity(
    @PrimaryKey val id: String,
    val source: String, // "CISA_KEV" or "FEODO_C2"
    val indicator: String, // CVE ID or IP:Port
    val title: String,
    val vendorOrFamily: String,
    val productOrCountry: String,
    val description: String,
    val requiredAction: String,
    val dateAdded: String,
    val dueDate: String,
    val severity: String, // "CRITICAL", "HIGH", "MEDIUM"
    val knownRansomware: Boolean,
    val cwes: String,
    val sha256Fingerprint: String,
    val fetchedAt: Long,
)

@Entity(tableName = "breach_alerts")
data class BreachAlertEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestamp: Long,
    val severity: String, // "CRITICAL", "HIGH", "MEDIUM", "INFO"
    val category: String, // "TRAFFIC_SPIKE", "NETWORK_RISK", "THREAT_MATCH", "CRYPTO_INTEGRITY", "AUDIT"
    val title: String,
    val details: String,
    val indicator: String,
    val resolved: Boolean = false,
    val prevHash: String,
    val entryHash: String,
)

@Entity(tableName = "audit_logs")
data class AuditLogEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestamp: Long,
    val operation: String, // "SHA-256", "AES-GCM-ENC", "AES-GCM-DEC", "HMAC", "IOC-SCAN", "FEED-SYNC", "VERIFY"
    val summary: String,
    val digestPreview: String,
    val status: String, // "VERIFIED", "WARNING", "BLOCKED", "OK"
    val prevHash: String,
    val entryHash: String,
)

@Entity(tableName = "traffic_points")
data class TrafficPointEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val timestamp: Long,
    val rxKbps: Float,
    val txKbps: Float,
    val transport: String,
)
