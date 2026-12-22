package com.ghostdeveloper.spdecode.cloud

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import kotlinx.coroutines.CancellationException

/**
 * Persistent outbox for server-required ad reports (op 31). A displayed /
 * closed / skipped event must survive process death and offline periods:
 * the server counts a required token with no report as "missed", and a late
 * honest report un-counts it. Reports are idempotent on the server, so
 * retrying is always safe. Only the opaque token, event and reason are
 * stored — never account data, decoded content or device identifiers.
 *
 * Delivery is batched: one request carries up to [MAX_BATCH] reports,
 * so a backlog never turns into a burst of requests that could
 * rate-limit the user. Flushing is background-only and never throws
 * to the UI; a rate-limited flush stops at once and keeps the queue.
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

    /** Outcome of one flush; [rateLimitedRetryAfterMillis] tells the
     * caller when it may try again without hammering the server. */
    data class FlushResult(val delivered:Int,
        val rateLimitedRetryAfterMillis:Long?=null)

    /**
     * Deliver the queue in batches of [MAX_BATCH] reports per request.
     * [sendBatch] carries a whole chunk in one request; [sendSingle]
     * is only the fallback for a server that does not accept the batch
     * shape yet. Failed entries stay queued for the next flush, a
     * rate limit stops the flush immediately, and nothing here ever
     * blocks or fails the user: reporting is best-effort background.
     */
    suspend fun flush(sendBatch:suspend (List<Entry>)->Unit,
                      sendSingle:suspend (Entry)->Unit):FlushResult =
        flushAdsReportEntries(pending(),{ remove(it) },sendBatch,sendSingle)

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

    companion object {
        const val PREFS="ads_report_outbox"
        const val KEY="entries"
        const val MAX_ENTRIES=64
        const val MAX_BATCH=32
        val TOKEN_PATTERN=Regex("[A-Za-z0-9_-]{32,128}")
        val EVENTS=setOf("displayed","closed","skipped","failed")
    }
}

/**
 * Batch flush algorithm, separated from storage so it is unit-tested
 * with fake senders. Chunks of [AdsReportOutbox.MAX_BATCH] go in one
 * request each. Only a batch-shape rejection (invalid request/input)
 * falls back to single reports, and even then a rate limit stops
 * everything at once: ads reporting must never consume the user's
 * request budget or delay decoding. Entries the server definitively
 * rejects as invalid/unknown are dropped so one poison report cannot
 * block the queue forever; every other failure keeps its entries.
 */
internal suspend fun flushAdsReportEntries(
    entries:List<AdsReportOutbox.Entry>,
    remove:(AdsReportOutbox.Entry)->Unit,
    sendBatch:suspend (List<AdsReportOutbox.Entry>)->Unit,
    sendSingle:suspend (AdsReportOutbox.Entry)->Unit,
):AdsReportOutbox.FlushResult {
    var delivered=0
    fun rateLimited(failure:CloudDecodeClient.Failure) =
        AdsReportOutbox.FlushResult(delivered,
            failure.retryAfterMillis.coerceIn(60_000L,3_600_000L))
    for(chunk in entries.chunked(AdsReportOutbox.MAX_BATCH)) {
        try {
            sendBatch(chunk)
            chunk.forEach(remove)
            delivered+=chunk.size
            continue
        }catch(error:CancellationException) {
            throw error
        }catch(error:Exception) {
            val failure=error as? CloudDecodeClient.Failure
            if(failure!=null && (failure.code=="RATE_LIMITED" ||
                    failure.httpStatus==429))return rateLimited(failure)
            if(failure==null || failure.code !in
                    setOf("INVALID_REQUEST","INVALID_INPUT"))
                return AdsReportOutbox.FlushResult(delivered)
            // Batch shape not accepted (older server): fall through
            // to single reports for this chunk only.
        }
        for(entry in chunk) {
            try {
                sendSingle(entry)
                remove(entry)
                delivered++
            }catch(error:CancellationException) {
                throw error
            }catch(error:Exception) {
                val failure=error as? CloudDecodeClient.Failure
                if(failure!=null && (failure.code=="RATE_LIMITED" ||
                        failure.httpStatus==429))return rateLimited(failure)
                if(failure!=null && failure.code in setOf(
                        "INVALID_REQUEST","INVALID_INPUT",
                        "INVALID_REFERENCE","NOT_FOUND")) {
                    // Definitively rejected report: drop it and keep
                    // delivering the rest instead of blocking forever.
                    remove(entry)
                    continue
                }
                return AdsReportOutbox.FlushResult(delivered)
            }
        }
    }
    return AdsReportOutbox.FlushResult(delivered)
}
