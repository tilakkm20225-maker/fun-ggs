package com.example.security

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.TrafficStats
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow

data class NetworkTelemetry(
    val timestamp: Long = System.currentTimeMillis(),
    val connected: Boolean = false,
    val transport: String = "Offline",
    val isVpnActive: Boolean = false,
    val isValidated: Boolean = false,
    val isMetered: Boolean = false,
    val downstreamMbps: Int = 0,
    val upstreamMbps: Int = 0,
    val rxKbps: Float = 0f,
    val txKbps: Float = 0f,
    val totalSessionRxBytes: Long = 0L,
    val totalSessionTxBytes: Long = 0L,
    val securityNotes: List<String> = emptyList(),
)

class NetworkMonitor(context: Context) {
    private val connectivityManager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    fun snapshot(): NetworkTelemetry {
        val network = connectivityManager.activeNetwork
        val caps = network?.let { connectivityManager.getNetworkCapabilities(it) }

        if (network == null || caps == null) {
            return NetworkTelemetry(
                connected = false,
                transport = "Offline",
                securityNotes = listOf("No active network interface detected."),
            )
        }

        val isVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        val isWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        val isCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
        val isEthernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        val isValidated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        val isMetered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)

        val transport = buildString {
            when {
                isWifi -> append("Wi-Fi")
                isCellular -> append("Cellular")
                isEthernet -> append("Ethernet")
                else -> append("Other")
            }
            if (isVpn) append(" + VPN")
        }

        val notes = mutableListOf<String>()
        if (!isVpn) {
            notes.add("No active VPN tunnel — outbound metadata visible to upstream network.")
        } else {
            notes.add("Encrypted VPN tunnel detected on active route.")
        }
        if (!isValidated) {
            notes.add("Captive portal or unvalidated DNS/internet path detected.")
        }
        if (isWifi && !isVpn) {
            notes.add("Verify Wi-Fi uses WPA3/WPA2-AES before transmitting sensitive data.")
        }

        return NetworkTelemetry(
            connected = true,
            transport = transport,
            isVpnActive = isVpn,
            isValidated = isValidated,
            isMetered = isMetered,
            downstreamMbps = (caps.linkDownstreamBandwidthKbps / 1000).coerceAtLeast(0),
            upstreamMbps = (caps.linkUpstreamBandwidthKbps / 1000).coerceAtLeast(0),
            securityNotes = notes,
        )
    }

    fun observeTelemetry(intervalMs: Long = 1500L): Flow<NetworkTelemetry> = flow {
        val startRx = readTotalRx()
        val startTx = readTotalTx()
        var prevRx = startRx
        var prevTx = startTx
        var prevTime = System.currentTimeMillis()

        emit(snapshot())

        while (true) {
            delay(intervalMs)
            val now = System.currentTimeMillis()
            val curRx = readTotalRx()
            val curTx = readTotalTx()
            val dtSec = ((now - prevTime).coerceAtLeast(250L)) / 1000f

            val deltaRx = if (curRx >= prevRx && prevRx >= 0L) curRx - prevRx else 0L
            val deltaTx = if (curTx >= prevTx && prevTx >= 0L) curTx - prevTx else 0L

            val rxKbps = (deltaRx / 1024f) / dtSec
            val txKbps = (deltaTx / 1024f) / dtSec

            val sessionRx = if (curRx >= startRx && startRx >= 0L) curRx - startRx else 0L
            val sessionTx = if (curTx >= startTx && startTx >= 0L) curTx - startTx else 0L

            prevRx = curRx
            prevTx = curTx
            prevTime = now

            emit(
                snapshot().copy(
                    timestamp = now,
                    rxKbps = rxKbps.coerceAtLeast(0f),
                    txKbps = txKbps.coerceAtLeast(0f),
                    totalSessionRxBytes = sessionRx,
                    totalSessionTxBytes = sessionTx,
                ),
            )
        }
    }

    private fun readTotalRx(): Long {
        val v = TrafficStats.getTotalRxBytes()
        return if (v == TrafficStats.UNSUPPORTED.toLong()) -1L else v
    }

    private fun readTotalTx(): Long {
        val v = TrafficStats.getTotalTxBytes()
        return if (v == TrafficStats.UNSUPPORTED.toLong()) -1L else v
    }
}
