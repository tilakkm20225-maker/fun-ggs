package com.example.data.remote

import com.squareup.moshi.Json
import com.squareup.moshi.JsonClass

@JsonClass(generateAdapter = true)
data class CisaKevCatalogDto(
    @Json(name = "title") val title: String? = null,
    @Json(name = "catalogVersion") val catalogVersion: String? = null,
    @Json(name = "dateReleased") val dateReleased: String? = null,
    @Json(name = "count") val count: Int? = null,
    @Json(name = "vulnerabilities") val vulnerabilities: List<CisaVulnerabilityDto> = emptyList(),
)

@JsonClass(generateAdapter = true)
data class CisaVulnerabilityDto(
    @Json(name = "cveID") val cveId: String,
    @Json(name = "vendorProject") val vendorProject: String = "Unknown Vendor",
    @Json(name = "product") val product: String = "Unknown Product",
    @Json(name = "vulnerabilityName") val vulnerabilityName: String = "",
    @Json(name = "dateAdded") val dateAdded: String = "",
    @Json(name = "shortDescription") val shortDescription: String = "",
    @Json(name = "requiredAction") val requiredAction: String = "",
    @Json(name = "dueDate") val dueDate: String = "",
    @Json(name = "knownRansomwareCampaignUse") val knownRansomwareCampaignUse: String = "Unknown",
    @Json(name = "cwes") val cwes: List<String> = emptyList(),
)

@JsonClass(generateAdapter = true)
data class FeodoC2EntryDto(
    @Json(name = "ip_address") val ipAddress: String,
    @Json(name = "port") val port: Int = 0,
    @Json(name = "status") val status: String = "online",
    @Json(name = "hostname") val hostname: String? = null,
    @Json(name = "as_number") val asNumber: Long? = null,
    @Json(name = "as_name") val asName: String? = null,
    @Json(name = "country") val country: String? = null,
    @Json(name = "first_seen") val firstSeen: String = "",
    @Json(name = "last_online") val lastOnline: String? = null,
    @Json(name = "malware") val malware: String = "Unknown Botnet",
)
