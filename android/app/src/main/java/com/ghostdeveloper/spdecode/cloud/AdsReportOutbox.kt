package com.ghostdeveloper.spdecode.cloud

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * Persistent outbox for server-required ad reports (op 31). A displayed /
 * closed / skipped event must survive process death and offline periods:
 * the server counts a required token with no report as "missed", and a late
 * honest report un-counts it. Reports are idempotent on the server, so
 * retrying is always safe. Only the opaque token, event and reason are
 * stored — never account data, decoded content or device identifiers.
 */
internal class AdsReportOutbox(context:Context) {
    data class Entry(val token:String,val event:String,val reason:String?,
        val queuedAt:Long)

    private val preferences=context.applicationContext
        .getSharedPreferences(PREFS,Context.MODE_PRIVATE)

    @Synchronized
    fun enqueue(token:String,event:String,reason:String?=null) {
        if(!token.matches(TOKEN_PATTERN))return
        if(event !in EVENTS)return
        val entries=read().toMutableList()
        // One entry per (token,event): displayed then closed both matter,
        // duplicates of the same event do not.
        if(entries.any { it.token==token && it.event==event })return
        entries.add(Entry(token,event,reason,System.currentTimeMillis()))
        // Bounded: oldest reports are the least useful (server forgives a
        // late report, but an unbounded queue helps nobody).
        while(entries.size>MAX_ENTRIES)entries.removeAt(0)
        write(entries)
    }

    @Synchronized
    fun pending():List<Entry> = read()

    @Synchronized
    fun remove(entry:Entry) {
        write(read().filterNot { it.token==entry.token && it.event==entry.event })
    }

    /**
     * Try to deliver every queued report once. [send] throws on failure;
     * failed entries stay queued for the next flush (next decode / start).
     * Returns how many were delivered.
     */
    suspend fun flush(send:suspend (Entry)->Unit):Int {
        var delivered=0
        for(entry in pending()) {
            try {
                send(entry)
                remove(entry)
                delivered++
            }catch(_:Exception) {
                // Offline / session expired / server down: keep queued.
                // Stop at the first failure to avoid hammering a dead link.
                break
            }
        }
        return delivered
    }

    private fun read():List<Entry> {
        val raw=preferences.getString(KEY,null)?:return emptyList()
        return runCatching {
            val array=JSONArray(raw)
            buildList {
                for(index in 0 until array.length()) {
                    val item=array.optJSONObject(index)?:continue
                    val token=item.optString("token")
                    val event=item.optString("event")
                    if(token.matches(TOKEN_PATTERN) && event in EVENTS)add(Entry(
                        token,event,
                        item.optString("reason").takeIf { it.isNotBlank() },
                        item.optLong("queuedAt",0L),
                    ))
                }
            }
        }.getOrDefault(emptyList())
    }

    private fun write(entries:List<Entry>) {
        val array=JSONArray()
        for(entry in entries)array.put(JSONObject()
            .put("token",entry.token).put("event",entry.event)
            .put("reason",entry.reason).put("queuedAt",entry.queuedAt))
        preferences.edit().putString(KEY,array.toString()).apply()
    }

    private companion object {
        const val PREFS="ads_report_outbox"
        const val KEY="entries"
        const val MAX_ENTRIES=64
        val TOKEN_PATTERN=Regex("[A-Za-z0-9_-]{32,128}")
        val EVENTS=setOf("displayed","closed","skipped","failed")
    }
}
