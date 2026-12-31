package com.droidprobe.app.data.db

import androidx.room.Database
import androidx.room.RoomDatabase
import com.droidprobe.app.data.db.dao.AnalysisResultDao
import com.droidprobe.app.data.db.entity.AnalysisResultEntity

@Database(
    entities = [AnalysisResultEntity::class],
    version = 4,
    exportSchema = false
)
abstract class DroidProbeDatabase : RoomDatabase() {
    abstract fun analysisResultDao(): AnalysisResultDao
}
