package com.ghostdeveloper.spdecode

import android.content.Context
import java.io.IOException
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map

private val Context.historyPreferencesStore by preferencesDataStore(Q3.d(41,9,252,210,181,154,112,86,127,25,249,220,186,130,126,82,103,26,237,211,178,140,106,68,49))

data class SavedHistoryPreferences(val retentionDays:Int=0,val selectedId:String?=null,val lastTab:Int=0)

/**
 * DataStore contains ONLY non-secret settings / an optional opaque UUID.
 * Raw texts, decrypted fields, favorites and filenames remain inside
 * the no-backup AndroidKeyStore-encrypted history store.
 */
class HistoryPreferences(context:Context) {
    private val store=context.applicationContext.historyPreferencesStore
    private val retentionKey=intPreferencesKey("retention_days")
    private val currentKey=stringPreferencesKey("current_result_id")
    private val tabKey=intPreferencesKey("last_tab")

    val values:Flow<SavedHistoryPreferences> = store.data
        .catch { if(it is IOException) emit(androidx.datastore.preferences.core.emptyPreferences())
                 else throw it }
        .map { prefs ->
            SavedHistoryPreferences(
                retentionDays=prefs[retentionKey].takeIf { it in choices }?:0,
                selectedId=prefs[currentKey],
                lastTab=prefs[tabKey]?.takeIf{it in 0..3}?:0,
            )
        }

    suspend fun setLastTab(tab:Int) {
        require(tab in 0..3)
        store.edit { it[tabKey]=tab }
    }
    suspend fun setRetentionDays(days:Int) {
        require(days in choices)
        store.edit { it[retentionKey]=days }
    }
    suspend fun setSelectedId(id:String?) {
        store.edit { values ->
            if(id==null) values.remove(currentKey)
            else {
                require(runCatching { java.util.UUID.fromString(id).toString()==id }
                    .getOrDefault(false))
                values[currentKey]=id
            }
        }
    }
    companion object {
        val choices=setOf(0,7,30,90,365)
    }
}
