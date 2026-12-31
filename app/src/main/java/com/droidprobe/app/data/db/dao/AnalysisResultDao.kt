package com.droidprobe.app.data.db.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import com.droidprobe.app.data.db.entity.AnalysisResultEntity
import kotlinx.coroutines.flow.Flow

data class CrossAppSummaryRow(
    val packageName: String,
    val appName: String,
    val crossAppSummaryJson: ByteArray
)

@Dao
interface AnalysisResultDao {

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertAnalysisResult(entity: AnalysisResultEntity)

    @Query("SELECT * FROM analysis_results WHERE packageName = :packageName")
    suspend fun getAnalysisResult(packageName: String): AnalysisResultEntity?

    @Query("SELECT * FROM analysis_results ORDER BY analyzedAt DESC")
    fun getAllAnalysisResults(): Flow<List<AnalysisResultEntity>>

    @Query(
        "SELECT packageName, appName, crossAppSummaryJson FROM analysis_results " +
            "WHERE analysisVersion = :version AND crossAppSummaryJson IS NOT NULL AND packageName != :excludePackage"
    )
    suspend fun getCrossAppSummariesExcept(version: Int, excludePackage: String): List<CrossAppSummaryRow>

    @Query("DELETE FROM analysis_results WHERE packageName = :packageName")
    suspend fun deleteAnalysisResult(packageName: String)
}
