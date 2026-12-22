package com.ghostdeveloper.spdecode

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/** Public, unsigned store catalog is DISPLAY DATA only. Prices must be re-quoted
 * by the authenticated server before any real checkout. Prices and currencies
 * are server-owned; absent prices never become locally invented prices. */
internal data class StoreCreditOffer(
    val planId:String, val credits:Int, val priceCents:Int, val available:Boolean,
    val prices:Map<String,Int> = mapOf("USD" to priceCents),val providers:List<String> = emptyList()
)
internal data class StoreApiOffer(
    val planId:String, val days:Int, val priceCents:Int, val available:Boolean,
    val prices:Map<String,Int> = mapOf("USD" to priceCents),val providers:List<String> = emptyList()
)
internal data class StoreAdFreeOffer(
    val priceCents:Int,val version:Int,val available:Boolean,val providers:List<String>,
    val prices:Map<String,Int> = mapOf("USD" to priceCents)
)
internal data class NativeStoreCatalog(
    val adFree:StoreAdFreeOffer?,
    val creditPacks:List<StoreCreditOffer>,
    val apiPlans:List<StoreApiOffer>,
    val creditsVersion:Int,
    val apiVersion:Int,
    val authEnabled:Boolean,
    val live:Boolean
) {
    // Visibility is server-owned: a priced plan delivered by the server is
    // shown with its server price and a Buy button even while the sale is
    // disabled. The app never invents a plan, a price or visibility, and a
    // plan the server does not deliver is not shown as purchasable.
    // Sandbox is never a customer-facing purchase.
    val serverSalesOpen:Boolean get()=live&&authEnabled
    // Play builds keep public sale off until Pedro orders otherwise; the
    // button then stays visible (when the server delivers the plan) but grey.
    val publicSalesOpen:Boolean get()=live&&authEnabled&&!BuildConfig.SPDECODE_PLAY_UPDATES
    fun saleEnabled(available:Boolean,providers:List<String>,prices:Map<String,Int>,
        version:Int,buildAllows:Boolean=!BuildConfig.SPDECODE_PLAY_UPDATES):Boolean =
        serverSalesOpen&&buildAllows&&available&&version>0&&
            prices.keys.any{currency->providers.any{p->p!="mercadopago"||currency=="MXN"}}
    fun creditSaleEnabled(offer:StoreCreditOffer,
        buildAllows:Boolean=!BuildConfig.SPDECODE_PLAY_UPDATES):Boolean =
        saleEnabled(offer.available,offer.providers,offer.prices,creditsVersion,buildAllows)
    fun apiSaleEnabled(offer:StoreApiOffer,
        buildAllows:Boolean=!BuildConfig.SPDECODE_PLAY_UPDATES):Boolean =
        saleEnabled(offer.available,offer.providers,offer.prices,apiVersion,buildAllows)
    fun adFreeSaleEnabled(offer:StoreAdFreeOffer,
        buildAllows:Boolean=!BuildConfig.SPDECODE_PLAY_UPDATES):Boolean =
        saleEnabled(offer.available,offer.providers,offer.prices,offer.version,buildAllows)
    val purchasableCreditPacks:List<StoreCreditOffer> get()=
        creditPacks.filter{creditSaleEnabled(it)}
    val purchasableApiPlans:List<StoreApiOffer> get()=
        apiPlans.filter{apiSaleEnabled(it)}
    val adFreeForSale:StoreAdFreeOffer? get()=adFree?.takeIf{adFreeSaleEnabled(it)}
    companion object {
        // In-memory store cache: entering the store / ad-free page repeatedly
        // must not re-download the catalog every time. Prices are display
        // data only and are re-quoted server-side before checkout, so a few
        // minutes of display staleness is safe; "refresh prices" forces it.
        private const val CACHE_TTL_MS=5L*60L*1000L
        @Volatile private var cachedCatalog:NativeStoreCatalog?=null
        @Volatile private var cachedAtMs:Long=0L
        private val loadMutex=Mutex()
        /** Last catalog in memory (possibly stale), for instant display. */
        fun cached():NativeStoreCatalog?=cachedCatalog
        suspend fun load(forceRefresh:Boolean=false):NativeStoreCatalog?{
            if(!forceRefresh){
                cachedCatalog?.takeIf{
                    System.currentTimeMillis()-cachedAtMs in 0..CACHE_TTL_MS
                }?.let{return it}
            }
            // Single-flight: concurrent store entries share one download.
            return loadMutex.withLock{
                if(!forceRefresh){
                    cachedCatalog?.takeIf{
                        System.currentTimeMillis()-cachedAtMs in 0..CACHE_TTL_MS
                    }?.let{return@withLock it}
                }
                val fresh=fetch(forceRefresh)
                if(fresh!=null){
                    cachedCatalog=fresh
                    cachedAtMs=System.currentTimeMillis()
                    fresh
                }else cachedCatalog // stale display beats an empty store
            }
        }
        private suspend fun fetch(forceRefresh:Boolean):NativeStoreCatalog?=withContext(Dispatchers.IO) {
            var connection:HttpURLConnection?=null
            try {
                val q=NativeProfileRules.r(19,0,"")
                connection=URL(q[0]).openConnection() as HttpURLConnection
                connection.instanceFollowRedirects=false
                connection.connectTimeout=8000
                connection.readTimeout=8000
                connection.setRequestProperty(q[2],q[3])
                connection.setRequestProperty(q[4],if(forceRefresh)"no-cache" else q[5])
                if(connection.responseCode!=200)return@withContext null
                if(!connection.contentType.orEmpty().lowercase().startsWith(q[10]))
                    return@withContext null
                val payload=connection.inputStream.use{stream->
                    // A tiny bounded catalog; never parse unbounded remote JSON.
                    val out=java.io.ByteArrayOutputStream()
                    val chunk=ByteArray(4096)
                    while(true){
                        val read=stream.read(chunk)
                        if(read<0)break
                        if(out.size()+read>128*1024)return@withContext null
                        out.write(chunk,0,read)
                    }
                    out.toString(Charsets.UTF_8.name())
                }
                parse(payload)
            } catch(_:Exception){null}
            finally{connection?.disconnect()}
        }
        private fun prices(plan:JSONObject):Map<String,Int> =
            listOf("USD","MXN","EUR").mapNotNull { currency->
                val amount=plan.optJSONObject("prices")?.optInt(currency,0)?:0
                if(amount in 100..1_000_000)currency to amount else null
            }.toMap()
        private fun providers(product:JSONObject):List<String> {
            val array=product.optJSONArray("providers")?:return emptyList()
            return (0 until minOf(array.length(),8)).mapNotNull { i->
                array.optString(i).takeIf { it in setOf("stripe","paypal","mercadopago") }
            }.distinct()
        }
        internal fun parse(payload:String):NativeStoreCatalog? {
            if(payload.length>128*1024)return null
            val root=runCatching{JSONObject(payload)}.getOrNull()?:return null
            val products=root.optJSONArray("products")?:return null
            var ads:StoreAdFreeOffer?=null
            var credits=emptyList<StoreCreditOffer>()
            var api=emptyList<StoreApiOffer>()
            var creditVersion=0
            var apiVersion=0
            for(i in 0 until minOf(products.length(),25)){
                val product=products.optJSONObject(i)?:continue
                val id=product.optString("id")
                if(id !in setOf("analysis-credits","api-ip","ads-free"))continue
                if(id=="ads-free"){
                    val plan=product.optJSONArray("plans")?.optJSONObject(0)
                    if(plan?.optString("id")=="base" && plan.optInt("days")==30){
                        val amounts=prices(plan)
                        val methods=providers(product)
                        val cents=amounts["USD"]?:amounts.values.firstOrNull()?:0
                        if(cents in 100..1_000_000){
                            ads=StoreAdFreeOffer(cents,product.optInt("version",0),
                                plan.optBoolean("available",false),
                                methods,amounts)
                        }
                    }
                    continue
                }
                val plans=product.optJSONArray("plans")?:continue
                if(id=="analysis-credits")creditVersion=product.optInt("version",0)
                else apiVersion=product.optInt("version",0)
                for(j in 0 until minOf(plans.length(),30)){
                    val plan=plans.optJSONObject(j)?:continue
                    val term=plan.optString("id")
                    val amounts=prices(plan)
                    val price=amounts["USD"]?:amounts.values.firstOrNull()?:0
                    if(price !in 100..1_000_000 || term.isBlank())continue
                    val enabled=plan.optBoolean("available",false)
                    if(id=="analysis-credits"){
                        val amount=plan.optInt("credits",0)
                        if(amount !in 1..100 || term!="${amount}c")continue
                        credits=credits+StoreCreditOffer(term,amount,price,enabled,
                            amounts,providers(product))
                    }else{
                        val days=plan.optInt("days",0)
                        if(days !in 1..3650 || term !in setOf("base","1m","2m","3m","6m","12m"))
                            continue
                        api=api+StoreApiOffer(term,days,price,enabled,amounts,providers(product))
                    }
                }
            }
            return NativeStoreCatalog(ads,
                credits.distinctBy{it.planId}.sortedBy{it.credits},
                api.distinctBy{it.planId}.sortedBy{it.days},
                creditVersion,apiVersion,root.optBoolean("authEnabled",false),
                root.optBoolean("live",false))
        }
    }
}
