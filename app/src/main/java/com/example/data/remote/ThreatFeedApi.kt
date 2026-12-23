package com.example.data.remote

import com.squareup.moshi.Moshi
import com.squareup.moshi.Types
import com.squareup.moshi.kotlin.reflect.KotlinJsonAdapterFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.TimeUnit

data class LiveFeedsPayload(
    val kevCatalogVersion: String?,
    val kevItems: List<CisaVulnerabilityDto>,
    val kevError: String?,
    val c2Items: List<FeodoC2EntryDto>,
    val c2Error: String?,
    val fetchedAt: Long = System.currentTimeMillis(),
)

class ThreatFeedApi {
    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(12, TimeUnit.SECONDS)
        .readTimeout(18, TimeUnit.SECONDS)
        .callTimeout(25, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    private val moshi: Moshi = Moshi.Builder()
        .addLast(KotlinJsonAdapterFactory())
        .build()

    private val kevAdapter = moshi.adapter(CisaKevCatalogDto::class.java)
    private val feodoListType = Types.newParameterizedType(List::class.java, FeodoC2EntryDto::class.java)
    private val feodoAdapter = moshi.adapter<List<FeodoC2EntryDto>>(feodoListType)

    suspend fun fetchAllFeeds(): LiveFeedsPayload = withContext(Dispatchers.IO) {
        var kevVersion: String? = null
        var kevList: List<CisaVulnerabilityDto> = emptyList()
        var kevErr: String? = null

        try {
            val kevJson = fetchHttpsJson(CISA_KEV_URL)
            val parsed = kevAdapter.fromJson(kevJson)
            if (parsed != null) {
                kevVersion = parsed.catalogVersion
                // Keep the 120 most recently added exploited vulnerabilities for snappy on-device scanning
                kevList = parsed.vulnerabilities
                    .sortedByDescending { it.dateAdded }
                    .take(120)
            } else {
                kevErr = "CISA feed returned empty catalog"
            }
        } catch (e: Exception) {
            kevErr = e.message ?: "Unable to reach CISA KEV feed"
        }

        var c2List: List<FeodoC2EntryDto> = emptyList()
        var c2Err: String? = null
        try {
            val feodoJson = fetchHttpsJson(FEODO_C2_URL)
            val parsed = feodoAdapter.fromJson(feodoJson)
            if (parsed != null) {
                c2List = parsed.take(120)
            } else {
                c2Err = "Feodo feed returned empty list"
            }
        } catch (e: Exception) {
            c2Err = e.message ?: "Unable to reach Feodo Tracker feed"
        }

        LiveFeedsPayload(
            kevCatalogVersion = kevVersion,
            kevItems = kevList,
            kevError = kevErr,
            c2Items = c2List,
            c2Error = c2Err,
        )
    }

    private fun fetchHttpsJson(url: String): String {
        require(url.startsWith("https://")) { "Only HTTPS threat feeds are allowed" }
        val request = Request.Builder()
            .url(url)
            .header("Accept", "application/json")
            .header("User-Agent", "SentinelNet-Android/1.0")
            .build()
        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) {
                throw IllegalStateException("HTTP ${response.code} from feed")
            }
            return response.body?.string()
                ?: throw IllegalStateException("Empty response body")
        }
    }

    companion object {
        const val CISA_KEV_URL =
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        const val FEODO_C2_URL =
            "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"
    }
}
