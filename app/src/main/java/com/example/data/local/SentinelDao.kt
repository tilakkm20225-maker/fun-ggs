package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface SentinelDao {
    // Threats
    @Query("SELECT * FROM threats ORDER BY knownRansomware DESC, dateAdded DESC, fetchedAt DESC")
    fun observeThreats(): Flow<List<ThreatEntity>>

    @Query("SELECT * FROM threats")
    suspend fun getAllThreatsSnapshot(): List<ThreatEntity>

    @Query("SELECT COUNT(*) FROM threats WHERE source = 'CISA_KEV'")
    fun observeKevCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM threats WHERE source = 'FEODO_C2'")
    fun observeC2Count(): Flow<Int>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertThreats(items: List<ThreatEntity>)

    @Query("DELETE FROM threats WHERE source = :source")
    suspend fun clearThreatsBySource(source: String)

    // Breach Alerts (hash-chained)
    @Query("SELECT * FROM breach_alerts ORDER BY id DESC")
    fun observeAlerts(): Flow<List<BreachAlertEntity>>

    @Query("SELECT * FROM breach_alerts ORDER BY id ASC")
    suspend fun getAllAlertsOrderedAsc(): List<BreachAlertEntity>

    @Query("SELECT * FROM breach_alerts ORDER BY id DESC LIMIT 1")
    suspend fun getLastAlert(): BreachAlertEntity?

    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insertAlert(alert: BreachAlertEntity): Long

    @Query("UPDATE breach_alerts SET resolved = :resolved WHERE id = :id")
    suspend fun updateAlertResolved(id: Long, resolved: Boolean)

    @Query("DELETE FROM breach_alerts WHERE id = :id")
    suspend fun deleteAlertById(id: Long)

    @Query("DELETE FROM breach_alerts")
    suspend fun clearAllAlerts()

    // Audit Logs (hash-chained)
    @Query("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 150")
    fun observeAuditLogs(): Flow<List<AuditLogEntity>>

    @Query("SELECT * FROM audit_logs ORDER BY id ASC")
    suspend fun getAllAuditLogsOrderedAsc(): List<AuditLogEntity>

    @Query("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 1")
    suspend fun getLastAuditLog(): AuditLogEntity?

    @Insert(onConflict = OnConflictStrategy.ABORT)
    suspend fun insertAuditLog(log: AuditLogEntity): Long

    @Query("DELETE FROM audit_logs")
    suspend fun clearAllAuditLogs()

    // Traffic Points
    @Query("SELECT * FROM traffic_points ORDER BY timestamp DESC LIMIT 60")
    fun observeRecentTraffic(): Flow<List<TrafficPointEntity>>

    @Insert
    suspend fun insertTrafficPoint(point: TrafficPointEntity)

    @Query("DELETE FROM traffic_points WHERE id NOT IN (SELECT id FROM traffic_points ORDER BY timestamp DESC LIMIT 120)")
    suspend fun pruneTrafficPoints()
}
