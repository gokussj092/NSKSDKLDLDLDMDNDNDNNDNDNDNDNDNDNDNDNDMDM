package com.ghostdeveloper.spdecode

import android.content.res.Configuration
import android.util.Patterns
import com.ghostdeveloper.spdecode.cloud.CloudNoticePush
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import org.json.JSONObject
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import java.net.Inet6Address
import java.net.InetAddress

// Android-only storefront and account UI. All transactions, sessions, balances
// and price authority remain on the server. No WebView, browser or local API key.
private val black=Color(0xFF000000)
private val panel=Color(0xFF242424)
private val raised=Color(0xFF303030)
private val white=Color(0xFFF7F7F7)
private val muted=Color(0xFFB0B0B0)
private val stroke=Color(0xFF444444)
private val darkRed=Color(0xFFB71C1C)

// The app recreates on language changes; this helper is safe in click handlers.
private fun local(es:String,en:String):String =
    if(java.util.Locale.getDefault().language=="es")es else en

internal object CommercialServerIp {
    /** UI preflight only; the Node server separately checks the authoritative IP. */
    fun isPublicLiteral(input:String):Boolean {
        val value=input.trim()
        if(value.isEmpty()||value!=input||value.length>45||
            value.any{it.isWhitespace()||it=='%'||it=='@'||it=='/'})return false
        if(value.contains(':')){
            if(!Regex("[0-9a-fA-F:.]+").matches(value))return false
            val addr=runCatching { InetAddress.getByName(value) }.getOrNull()
            if(addr !is Inet6Address)return false
            val bytes=addr.address.map{it.toInt() and 255}
            val first=bytes[0]
            if(first !in 0x20..0x3f)return false
            // The documentation-only 2001:db8::/32 is not public.
            if(bytes[0]==0x20 && bytes[1]==0x01 &&
               bytes[2]==0x0d && bytes[3]==0xb8)return false
            return !addr.isAnyLocalAddress && !addr.isLoopbackAddress &&
                !addr.isLinkLocalAddress && !addr.isSiteLocalAddress
        }
        val pieces=value.split('.')
        if(pieces.size!=4||pieces.any{it.isEmpty()||it.length>3||
                (it.length>1&&it[0]=='0')||it.any{c->c !in '0'..'9'}})return false
        val a=pieces.map{it.toIntOrNull()?:return false}
        if(a.any{it !in 0..255})return false
        val (x,y,z)=a
        return when {
            x==0 || x==10 || x==127 || x>=224 ->false
            x==100 && y in 64..127 ->false
            x==169 && y==254 ->false
            x==172 && y in 16..31 ->false
            x==192 && (y==168 || (y==0&&z==0) ||
                (y==0&&z==2) || (y==88&&z==99)) ->false
            x==198 && ((y==18||y==19) || (y==51&&z==100)) ->false
            x==203 && y==0 && z==113 ->false
            else ->true
        }
    }
}

private data class ApiTerm(val key:String,val days:Int,val priceCents:Int,val currency:String,val available:Boolean)
private fun usd(cents:Int):String = "$"+(cents/100)+"."+((cents%100).toString().padStart(2,'0'))

@Composable
private fun SlateCard(content:@Composable ColumnScope.()->Unit) {
    Column(Modifier.fillMaxWidth().background(panel,RoundedCornerShape(20.dp))
        .padding(17.dp),verticalArrangement=Arrangement.spacedBy(13.dp),content=content)
}
@Composable
private fun PrimaryAction(text:String,enabled:Boolean=true,onClick:()->Unit) {
    Button(onClick=onClick,enabled=enabled,modifier=Modifier.fillMaxWidth(),
        shape=RoundedCornerShape(18.dp),
        colors=ButtonDefaults.buttonColors(containerColor=white,contentColor=Color.Black,
            disabledContainerColor=raised,disabledContentColor=muted),
        contentPadding=PaddingValues(vertical=15.dp)) {
        Text(text,fontWeight=FontWeight.SemiBold)
    }
}
@Composable
private fun Note(text:String) {
    Row(verticalAlignment=Alignment.Top,horizontalArrangement=Arrangement.spacedBy(8.dp)){
        Icon(Icons.Outlined.Info,null,tint=muted,modifier=Modifier.size(17.dp))
        Text(text,color=muted,fontSize=12.sp,lineHeight=17.sp,
            modifier=Modifier.weight(1f))
    }
}
@Composable
private fun ProductTile(name:String,description:String,price:String,details:String,icon:@Composable ()->Unit,
    showBuy:Boolean=false,buyEnabled:Boolean=false,onBuy:()->Unit={},
    onClick:()->Unit){
    Column(Modifier.fillMaxWidth().background(panel,RoundedCornerShape(19.dp))
        .clickable(onClick=onClick).padding(18.dp),
        verticalArrangement=Arrangement.spacedBy(13.dp)){
        Row(verticalAlignment=Alignment.CenterVertically,
            horizontalArrangement=Arrangement.spacedBy(14.dp)){
            Box(Modifier.size(55.dp).background(raised,RoundedCornerShape(15.dp)),
                contentAlignment=Alignment.Center){icon()}
            Column(Modifier.weight(1f),verticalArrangement=Arrangement.spacedBy(3.dp)){
                Text(name,fontWeight=FontWeight.Bold,fontSize=17.sp,color=white)
                Text(description,color=muted,fontSize=12.sp,lineHeight=17.sp)
            }
            Icon(Icons.Outlined.ChevronRight,null,tint=white)
        }
        HorizontalDivider(color=stroke)
        Row(verticalAlignment=Alignment.CenterVertically,
            horizontalArrangement=Arrangement.SpaceBetween,
            modifier=Modifier.fillMaxWidth()){
            Text(price,color=white,fontWeight=FontWeight.SemiBold,fontSize=16.sp)
            if(details.isNotEmpty())Text(details,color=white,fontSize=12.sp)
        }
        // Visible only when the server delivers a priced plan for this
        // product; white when the sale is enabled, grey while disabled.
        if(showBuy)StoreBuyButton(enabled=buyEnabled,onClick=onBuy)
    }
}
@Composable
private fun SimpleFeature(title:String,subtitle:String?=null){
    Row(verticalAlignment=Alignment.Top,horizontalArrangement=Arrangement.spacedBy(11.dp)){
        Icon(Icons.Outlined.CheckCircle,null,tint=white,modifier=Modifier.size(19.dp))
        Column(verticalArrangement=Arrangement.spacedBy(3.dp)){
            Text(title,color=white,fontSize=14.sp)
            if(subtitle!=null)Text(subtitle,color=muted,fontSize=12.sp)
        }
    }
}

/** Customer storefront: priced plans delivered by the server are visible
 * with their server price and a Buy button (white when the server sale is
 * enabled and this build may sell, grey while disabled). Plans or prices
 * the server does not deliver are never invented locally. */
@Composable
internal fun NativeCommerceScreens(start:String,onExit:()->Unit,
    onLegalLink:(String)->Unit={},onCheckoutUrl:(String)->Unit={},
    onSignedIn:(()->Unit)?=null) {
    val entryPage=start
    var page by rememberSaveable(start){mutableStateOf(entryPage)}
    var detail by rememberSaveable {mutableStateOf("home")}
    var term by rememberSaveable {mutableIntStateOf(0)}
    var creditIndex by rememberSaveable {mutableIntStateOf(0)}
    var serverIp by rememberSaveable {mutableStateOf("")}
    var notice by remember {mutableStateOf<String?>(null)}
    val context=LocalContext.current
    val language=context.resources.configuration.locales[0].language
    // Capture the actual app-specific locale, not Locale.getDefault().
    // The app's independent language selector overrides Activity resources.
    val local:(String,String)->String={es,en->CommerceI18n.translate(language,es,en)}
    val auth=remember(context){NativeCommerceAuth(context)}
    val scope=rememberCoroutineScope()
    var signingIn by remember {mutableStateOf(false)}
    var email by remember(start) { mutableStateOf("") }
    var emailPassword by remember(start) { mutableStateOf("") }
    var emailPasswordStep by remember(start) { mutableStateOf(false) }
    var acceptedPolicies by rememberSaveable {mutableStateOf(false)}
    var accountSnapshot by remember {mutableStateOf<JSONObject?>(null)}
    var accountSnapshotAtMs by remember {mutableLongStateOf(0L)}
    // Any snapshot assignment (fetch or merged mutation response) counts as
    // fresh, so page entries inside the window do not re-download the account.
    LaunchedEffect(accountSnapshot){
        if(accountSnapshot!=null)accountSnapshotAtMs=System.currentTimeMillis()
    }
    fun accountStale():Boolean=accountSnapshot==null ||
        System.currentTimeMillis()-accountSnapshotAtMs>60_000
    var ipEdit by rememberSaveable{mutableStateOf("")}
    LaunchedEffect(page,CommerceSession.user?.id){
        if(page=="account"){
            while(isActive){
                if(accountStale())accountSnapshot=auth.account()
                delay(60_000)
            }
        }else if(page in setOf("orders","api","security","ad-free","profile-edit","password","gift","delete-account","notifications","activity")){
            if(accountStale())accountSnapshot=auth.account()
        }
    }
    var catalog by remember {mutableStateOf(NativeStoreCatalog.cached())}
    var catalogLoaded by remember {mutableStateOf(catalog!=null)}
    // Store catalog is cached in memory (NativeStoreCatalog): re-entering
    // shows it instantly and only re-downloads after the TTL. Prices stay
    // server-owned and are re-quoted before any checkout.
    LaunchedEffect(page,detail){
        if(page=="store"||page=="ad-free"){
            if(catalog==null)catalogLoaded=false
            catalog=NativeStoreCatalog.load()
            catalogLoaded=true
            // Credit balance comes from the authenticated server snapshot,
            // refreshed only when missing/stale, not on every store entry.
            if(CommerceSession.user!=null&&accountStale())
                accountSnapshot=auth.account()
        }
    }
    // "Refresh prices": force the store catalog only; the account snapshot
    // is not re-downloaded for a price refresh.
    fun reloadCatalog(){
        scope.launch{
            catalog=NativeStoreCatalog.load(forceRefresh=true)
            catalogLoaded=true
        }
    }
    val disabledLabel=stringResource(R.string.store_temporarily_disabled)
    val publicSalesOpen=catalog?.publicSalesOpen==true
    // Visible offers are exactly the priced plans the server delivered,
    // whether or not the sale is currently enabled.
    val creditPacks=catalog?.creditPacks.orEmpty()
    val apiOffers=catalog?.apiPlans.orEmpty()
    val adFreeOffer=catalog?.adFree
    fun displayPrice(prices:Map<String,Int>,providers:List<String>):String{
        val currency=prices.keys.firstOrNull{code->
            providers.any{p->p!="mercadopago"||code=="MXN"}}
            ?:prices.keys.firstOrNull()?:return disabledLabel
        return usd(prices.getValue(currency))+" "+currency
    }
    val apiTerms=apiOffers.map {
        val currency=it.prices.keys.firstOrNull{code->
            it.providers.any{p->p!="mercadopago"||code=="MXN"}}
            ?:it.prices.keys.first()
        ApiTerm(it.planId,it.days,it.prices.getValue(currency),currency,it.available)
    }
    LaunchedEffect(apiTerms.size){if(term !in apiTerms.indices)term=0}
    LaunchedEffect(creditPacks.size){if(creditIndex !in creditPacks.indices)creditIndex=0}
    fun resetEmailStep(){
        emailPasswordStep = false
        emailPassword = ""
        notice = null
    }
    fun signInSucceeded(snapshot: JSONObject){
        accountSnapshot = snapshot
        resetEmailStep()
        email = ""
        CloudNoticePush.syncAccount(context)
        if(onSignedIn==null) page="account" else onSignedIn()
    }
    fun back(){
        if (page == "login") {
            if (signingIn) return
            val wasPasswordStep = emailPasswordStep
            resetEmailStep()
            if (wasPasswordStep) return
            email = ""
        }
        when {
            page=="profile-edit" -> if(start=="profile-edit")onExit() else page="account"
            page=="password" -> if(start=="password")onExit() else page="security"
            page=="gift" -> if(start=="gift")onExit() else {page="store";detail="home"}
            page=="delete-account" -> if(start=="delete-account")onExit() else page="account"
            page in setOf("support","report","notifications","activity","analysis-history") ->
                if(start==page)onExit() else page="account"
            page=="account" && start=="profile-edit" -> onExit()
            page in setOf("orders","api","security","ad-free") ->
                if(start==page)onExit() else page="account"
            page=="store" && detail!="home" -> detail="home"
            page=="login" && start!="login" -> page="account"
            page!=entryPage -> page=entryPage
            else -> onExit()
        }
    }
    BackHandler{back()}
    // Support owns its contact header and back navigation; do not nest the
    // generic SP-DECODE title above the contact's own toolbar.
    val supportOwnHeader=page in setOf("support","report") &&
        (!NativeDeviceAccountGuard.enabled(context)||NativeDeviceAccountGuard.unlocked)
    Column(Modifier.fillMaxSize().background(black).safeDrawingPadding()){
        if (page == "login") {
            IconButton(onClick = { back() }, enabled = !signingIn,
                modifier = Modifier.padding(start = 8.dp)) {
                Icon(Icons.Outlined.ArrowBack, local("Volver","Back"), tint = white)
            }
        } else if(!supportOwnHeader){
        Row(Modifier.fillMaxWidth().padding(horizontal=12.dp,vertical=9.dp),
            verticalAlignment=Alignment.CenterVertically){
            IconButton(onClick={back()}){
                Icon(Icons.Outlined.ArrowBack,local("Volver","Back"),tint=white)
            }
            Column(Modifier.weight(1f)){
                Text("SP-DECODE",color=white,fontWeight=FontWeight.Bold,fontSize=21.sp)
                Text(when(page) {
                    "account" -> local("Mi cuenta","My account")
                    "profile-edit" -> CommerceProfileText.get(language,"Edit profile")
                    "orders" -> CommerceAccountWords.get(language,"Your purchases")
                    "api" -> CommerceAccountWords.get(language,"API licenses")
                    "security" -> CommerceAccountWords.get(language,"Account security")
                    "password" -> CommerceSecurityText.get(language,"Password")
                    "gift" -> CommerceGiftText.get(language,"Redeem gift code")
                    "support" -> local("Soporte técnico","Technical support")
                    "report" -> local("Reportar un error","Report an issue")
                    "notifications" -> local("Notificaciones","Notifications")
                    "activity" -> local("Historial de operaciones","Activity history")
                    "analysis-history" -> local("Historial de análisis APK","APK analysis history")
                    "delete-account" -> local("Eliminar cuenta","Delete account")
                    "ad-free" -> CommerceAccountWords.get(language,"Ad-free experience")
                    else -> local("Tienda","Store")
                },color=muted,fontSize=12.sp)
            }

        }
        HorizontalDivider(color=Color(0xFF292929))
        }
        val chatPage=page in setOf("support","report","notifications","activity","analysis-history")
        val bodyModifier=if(supportOwnHeader)
            Modifier.weight(1f).fillMaxWidth()
        else if(chatPage)
            Modifier.weight(1f).fillMaxWidth()
                .padding(horizontal=15.dp,vertical=10.dp)
        else
            Modifier.weight(1f).fillMaxWidth().verticalScroll(rememberScrollState())
                .padding(horizontal=17.dp,vertical=19.dp)
        Column(bodyModifier,verticalArrangement=Arrangement.spacedBy(17.dp)){
            if(NativeDeviceAccountGuard.enabled(context) &&
                !NativeDeviceAccountGuard.unlocked &&
                page in setOf("account","orders","api","security","ad-free","profile-edit","password","gift","delete-account","support","report","notifications","activity","analysis-history"))
                CommerceAccountUnlockPage(language)
            else when(page){
                "store" -> when(detail){
                    "credits" -> {
                        Text(local("CRÉDITOS / ANÁLISIS APK","CREDITS / APK ANALYSIS"),
                            fontSize=11.sp,color=muted)
                        Text(stringResource(R.string.store_analysis_credits),
                            color=white,fontSize=26.sp,fontWeight=FontWeight.Bold)
                        Text(local("Un crédito permite analizar una aplicación APK/APKS elegible. Los archivos VPN normales no consumen estos créditos.",
                            "One credit covers one eligible APK/APKS analysis. Normal VPN file decoding does not use these credits."),
                            color=muted,fontSize=13.sp)
                        if(CommerceSession.user!=null){
                            val balance=accountSnapshot?.optJSONObject("credits")
                                ?.optInt("available",0)
                            if(balance!=null)SlateCard{
                                Row(verticalAlignment=Alignment.CenterVertically,
                                    horizontalArrangement=Arrangement.spacedBy(11.dp)){
                                    Icon(Icons.Outlined.Toll,null,tint=white,
                                        modifier=Modifier.size(24.dp))
                                    Text(stringResource(R.string.store_credit_balance,balance),
                                        color=white,fontWeight=FontWeight.SemiBold,
                                        fontSize=16.sp)
                                }
                            }
                        }
                        if(!catalogLoaded)LinearProgressIndicator(Modifier.fillMaxWidth(),color=white)
                        else if(creditPacks.isEmpty())
                            SlateCard{Text(disabledLabel,color=muted,fontWeight=FontWeight.SemiBold)}
                        else SlateCard{
                            Text(stringResource(R.string.store_choose_pack),
                                color=white,fontWeight=FontWeight.Bold)
                            creditPacks.forEachIndexed{index,pack->
                                Row(Modifier.fillMaxWidth().background(
                                    if(creditIndex==index)Color(0xFF414141)else raised,
                                    RoundedCornerShape(12.dp))
                                    .then(if(creditIndex==index)
                                        Modifier.border(1.dp,darkRed,RoundedCornerShape(12.dp))
                                        else Modifier)
                                    .clickable{creditIndex=index}
                                    .padding(13.dp),verticalAlignment=Alignment.CenterVertically){
                                    Icon(if(creditIndex==index)Icons.Outlined.CheckCircle
                                        else Icons.Outlined.RadioButtonUnchecked,null,
                                        tint=white,modifier=Modifier.size(20.dp))
                                    Spacer(Modifier.width(10.dp))
                                    Text(pack.credits.toString()+" "+
                                        stringResource(R.string.store_credits),
                                        color=white,modifier=Modifier.weight(1f))
                                    Text(displayPrice(pack.prices,pack.providers),color=white)
                                }
                            }
                            val selectedPack=creditPacks.getOrNull(creditIndex)
                            if(selectedPack!=null){
                                CommerceAdFreePurchase(language,null,auth,
                                    onSignIn={page="login"},onOpenCheckout=onCheckoutUrl,
                                    onReloadCatalog={reloadCatalog()},creditOffer=selectedPack,
                                    creditVersion=catalog?.creditsVersion?:0,
                                    publicSalesOpen=publicSalesOpen)
                            }
                        }
                    }
                    "api" -> {
                        Text("API / SP-DECODE",color=muted,fontSize=11.sp)
                        Text(local("API Comercial","Commercial API"),color=white,
                            fontSize=26.sp,fontWeight=FontWeight.Bold)
                        Text(local("Accede a los métodos de descifrado desde tu servidor usando una clave API y una IP pública autorizada.",
                            "Use decoding methods from your server with an API key bound to an authorized public IP."),
                            color=muted,fontSize=13.sp)
                        SlateCard{
                            Text(local("Servicios incluidos","Included services"),color=white,
                                fontWeight=FontWeight.Bold)
                            SimpleFeature(local("Descifrado de archivos","File decoding"))
                            SimpleFeature(local("Descifrado de textos","Text decoding"))
                            SimpleFeature(local("Métodos online","Online methods"))
                            SimpleFeature(local("Descifrado de catálogos","Catalog decoding"))
                            HorizontalDivider(color=stroke)
                            Row(verticalAlignment=Alignment.CenterVertically,
                                horizontalArrangement=Arrangement.spacedBy(9.dp)){
                                Icon(Icons.Outlined.Block,null,tint=darkRed)
                                Text(local("No incluye análisis de aplicaciones APK/APKS",
                                    "APK/APKS application analysis is not included"),
                                    color=muted,fontSize=13.sp,fontWeight=FontWeight.SemiBold)
                            }
                        }
                        if(!catalogLoaded)LinearProgressIndicator(Modifier.fillMaxWidth(),color=white)
                        else if(apiOffers.isEmpty())SlateCard{Text(disabledLabel,color=muted,fontWeight=FontWeight.SemiBold)}
                        else SlateCard{
                            Text(local("Duración del acceso","Access duration"),
                                color=white,fontWeight=FontWeight.Bold)
                            apiTerms.forEachIndexed{index,item->
                                Row(Modifier.fillMaxWidth().background(
                                    if(term==index)Color(0xFF414141)else raised,
                                    RoundedCornerShape(12.dp))
                                    .then(if(term==index)
                                        Modifier.border(1.dp,darkRed,RoundedCornerShape(12.dp))
                                        else Modifier)
                                    .clickable{term=index}
                                    .padding(13.dp),verticalAlignment=Alignment.CenterVertically){
                                    Icon(if(term==index)Icons.Outlined.CheckCircle
                                        else Icons.Outlined.RadioButtonUnchecked,null,
                                        tint=white,modifier=Modifier.size(20.dp))
                                    Spacer(Modifier.width(10.dp))
                                    Text(item.days.toString()+" "+local("días","days"),
                                        color=white,modifier=Modifier.weight(1f))
                                    Text(usd(item.priceCents)+" "+item.currency,color=white)
                                }
                            }
                            HorizontalDivider(color=stroke)
                            Text(local("IP pública del servidor (opcional al comprar)",
                                "Public server IP (optional at purchase)"),color=white,fontWeight=FontWeight.Bold)
                            OutlinedTextField(
                                value=serverIp,
                                onValueChange={serverIp=it.take(45)},
                                singleLine=true,
                                label={Text(local("IPv4 o IPv6 pública","Public IPv4 or IPv6"))},
                                placeholder={Text("195.233.233.12")},
                                leadingIcon={Icon(Icons.Outlined.Dns,null)},
                                isError=serverIp.isNotBlank()&&!CommercialServerIp.isPublicLiteral(serverIp),
                                modifier=Modifier.fillMaxWidth().testTag("commerce_api_public_server_ip"),
                                colors=OutlinedTextFieldDefaults.colors(
                                    focusedTextColor=white,unfocusedTextColor=white,
                                    focusedBorderColor=white,unfocusedBorderColor=stroke,
                                    focusedLabelColor=white,unfocusedLabelColor=muted,
                                    cursorColor=white),
                            )
                            if(serverIp.isNotBlank()&&!CommercialServerIp.isPublicLiteral(serverIp))
                                Text(local("Introduce una IP pública válida; no se permiten IP privadas, locales ni dominios.",
                                    "Enter a valid public IP; private, local and domain values are not accepted."),
                                    color=Color(0xFFFFB9B9),fontSize=12.sp)
                            Note(local("Puedes comprar sin IP y configurarla después desde Mi cuenta. La clave no funcionará sin vincular una IP pública válida. Puedes cambiarla más adelante.",
                                "You may buy without an IP, then bind a public server IP from My account before the key can be used. You may change it later."))
                            val selectedOffer=apiOffers.getOrNull(term)
                            if(selectedOffer!=null){
                                CommerceAdFreePurchase(language,null,auth,
                                    onSignIn={page="login"},onOpenCheckout=onCheckoutUrl,
                                    onReloadCatalog={reloadCatalog()},apiOffer=selectedOffer,apiVersion=catalog?.apiVersion?:0,
                                    allowedIp=serverIp.trim(),publicSalesOpen=publicSalesOpen,
                                    buyAllowed=serverIp.isBlank()||CommercialServerIp.isPublicLiteral(serverIp))
                            }
                        }
                    }
                    "ads" -> {
                        CommerceAdFreePurchase(language,adFreeOffer,auth,
                            publicSalesOpen=publicSalesOpen,
                            onSignIn={page="login"},onOpenCheckout=onCheckoutUrl,
                            onReloadCatalog={reloadCatalog()})
                    }
                    else -> {
                        SlateCard{
                            Row(verticalAlignment=Alignment.Top){
                                Column(Modifier.weight(1f)){
                                    Text(local("SERVICIOS SP-DECODE","SP-DECODE SERVICES"),
                                        color=muted,fontSize=11.sp)
                                    Spacer(Modifier.height(8.dp))
                                    Text(local("Tienda","Store"),
                                        color=white,fontSize=25.sp,fontWeight=FontWeight.Bold,
                                        lineHeight=29.sp)
                                }
                                Icon(Icons.Outlined.Storefront,null,
                                    modifier=Modifier.size(43.dp),tint=white)
                            }
                        }
                        if(!catalogLoaded)LinearProgressIndicator(
                            modifier=Modifier.fillMaxWidth(),color=white)
                        else if(catalog==null)Note(local(
                            "No se pudo cargar la tienda. Inténtalo de nuevo más tarde.",
                            "The store is unavailable. Please try again later."))
                        Text(local("Explorar productos","Browse products"),fontSize=19.sp,
                            fontWeight=FontWeight.Bold,color=white)
                        ProductTile(stringResource(R.string.store_analysis_credits),
                            local("Análisis de APK/APKS y resultados técnicos",
                                "APK/APKS analysis and technical results"),
                            creditPacks.firstOrNull()?.let{pack->
                                pack.credits.toString()+" "+
                                    stringResource(R.string.store_credits)+" · "+
                                    displayPrice(pack.prices,pack.providers)
                            }?:disabledLabel,
                            if(CommerceSession.user!=null)
                                accountSnapshot?.optJSONObject("credits")
                                    ?.let{stringResource(R.string.store_credit_balance,
                                        it.optInt("available",0))}.orEmpty()
                            else "",
                            {Icon(Icons.Outlined.Inventory2,null,tint=white,modifier=Modifier.size(29.dp))},
                            showBuy=creditPacks.isNotEmpty(),
                            buyEnabled=catalog?.purchasableCreditPacks?.isNotEmpty()==true,
                            onBuy={detail="credits"}){
                            detail="credits"
                        }
                        ProductTile(local("API Comercial","Commercial API"),
                            local("Archivos, textos, métodos online y catálogos",
                                "Files, text, online methods and catalogs"),
                            apiTerms.firstOrNull()?.let{offer->
                                usd(offer.priceCents)+" "+offer.currency
                            }?:disabledLabel,
                            "",
                            {Icon(Icons.Outlined.Code,null,tint=white,modifier=Modifier.size(29.dp))},
                            showBuy=apiOffers.isNotEmpty(),
                            buyEnabled=catalog?.purchasableApiPlans?.isNotEmpty()==true,
                            onBuy={detail="api"}){
                            detail="api"
                        }
                        ProductTile(stringResource(R.string.store_remove_ads),
                            local("Un mes completo sin publicidad","One month without ads"),
                            when {
                                CommerceSession.adFreeActive ->
                                    stringResource(R.string.store_active)
                                adFreeOffer!=null ->
                                    displayPrice(adFreeOffer.prices,adFreeOffer.providers)
                                else -> disabledLabel
                            },
                            if(CommerceSession.adFreeActive&&adFreeOffer!=null)
                                displayPrice(adFreeOffer.prices,adFreeOffer.providers)
                            else if(!CommerceSession.adFreeActive)
                                stringResource(R.string.store_no_subscription)
                            else "",
                            {AdFreeSymbol(modifier=Modifier.size(42.dp))},
                            showBuy=adFreeOffer!=null,
                            buyEnabled=adFreeOffer!=null&&
                                catalog?.adFreeSaleEnabled(adFreeOffer)==true,
                            onBuy={detail="ads"}){
                            detail="ads"
                        }
                        ProductTile(local("Canjear código de regalo","Redeem gift code"),
                            local("Una sorpresa te espera. Descúbrela al canjear tu código.",
                                "A surprise awaits. Redeem your code to discover it."),
                            local("Canjear","Redeem"),"",
                            {Icon(Icons.Outlined.CardGiftcard,null,tint=white,
                                modifier=Modifier.size(29.dp))}){
                            page="gift"
                        }
                        SlateCard{
                            Row(verticalAlignment=Alignment.CenterVertically){
                                Icon(Icons.Outlined.SupportAgent,null,tint=white)
                                Spacer(Modifier.width(11.dp))
                                Text(local("Soporte y facturación","Support & billing"),
                                    fontWeight=FontWeight.SemiBold,color=white)
                            }
                            Text(local("Gestiona tus compras y beneficios desde Mi cuenta.",
                                "Manage purchases and benefits in My account."),
                                color=muted,fontSize=13.sp)
                        }
                    }
                }

                "account" -> {
                    CommerceAccountHome(language,CommerceSession.user,accountSnapshot,
                        onSignIn={page="login"},onEdit={page="profile-edit"},
                        onSignOut={
                            scope.launch {
                                runCatching {auth.signOut()}
                                accountSnapshot=null
                                page="login"
                            }
                        },onNavigate={page=it})
                }
                "orders" -> CommerceOrdersPage(language,accountSnapshot)
                "notifications" -> CommerceNotificationCenter(language,auth,
                    onSignIn={page="login"},onOpen={route->page=route})
                "activity" -> CommerceActivityPage(language,auth,onSignIn={page="login"})
                "analysis-history" -> AppAnalysisHistoryScreen(language,auth,onSignIn={page="login"})
                "api" -> CommerceApiPage(language,accountSnapshot,
                    onUpdateIp={id,ip->auth.editApiIp(id,ip)},
                    // editApiIp already returns the merged snapshot.
                    onUpdated={accountSnapshot=it})
                "security" -> CommerceSecurityPage(language,CommerceSession.user,
                    hasPassword=accountSnapshot?.optJSONObject("user")?.optBoolean("hasPassword")==true,
                    onEdit={page="profile-edit"},onPassword={page="password"},
                    onSignOut={
                        scope.launch{
                            runCatching{auth.signOut()}
                            accountSnapshot=null
                            page="login"
                        }
                    })
                "ad-free" -> CommerceAdFreePage(language,
                    onExplore={page="store";detail="ads"})
                "password" -> CommercePasswordPage(language,auth,CommerceSession.user,
                    hasPassword=accountSnapshot?.optJSONObject("user")?.optBoolean("hasPassword")==true,
                    onSaved={accountSnapshot=it;page="security"})
                "gift" -> CommerceGiftRedeemPage(language,auth,
                    onSignIn={page="login"},onAccount={page="account"})
                "support" -> CommerceSupportPage(language,auth,false,
                    onSignIn={page="login"},onExit={back()})
                "report" -> CommerceSupportPage(language,auth,true,
                    onSignIn={page="login"},onExit={back()})
                "delete-account" -> CommerceDeleteAccountPage(language,auth,
                    onDeleted={accountSnapshot=null;page="login"})
                "profile-edit" -> {
                    CommerceProfileEditor(language=language,auth=auth,
                        user=CommerceSession.user,onCancel={page="account"},
                        onSaved={updated->
                            accountSnapshot=updated
                            page="account"
                        })
                }
                "login" -> {
                    val validEmail = Patterns.EMAIL_ADDRESS.matcher(email.trim()).matches()
                    val canUseDeviceLogin = remember(auth, signingIn) {
                        NativeDeviceAccountGuard.enabled(context) && NativeDeviceAccountGuard.supported(context) &&
                            auth.sessionToken() != null
                    }
                    val deviceLogin: (() -> Unit)? = if (canUseDeviceLogin) {
                        {
                            if (!signingIn) {
                                signingIn = true
                                notice = null
                                NativeDeviceAccountGuard.authenticate(
                                    context, context.getString(R.string.account_auth_device_prompt),
                                ) { ok ->
                                    if (ok) scope.launch {
                                        try {
                                            val snapshot = auth.account()
                                            if (snapshot != null) signInSucceeded(snapshot)
                                            else notice = context.getString(R.string.account_auth_session_expired)
                                        } finally {
                                            signingIn = false
                                        }
                                    } else signingIn = false
                                }
                            }
                        }
                    } else null
                    CommerceAuthLanding(language,acceptedPolicies,
                        busy = signingIn,
                        error = notice,
                        email = email,
                        onEmailChange = {
                            email = it.take(254)
                            notice = null
                        },
                        validEmail = validEmail,
                        passwordStep = emailPasswordStep,
                        password = emailPassword,
                        onPasswordChange = {
                            emailPassword = it.take(128)
                            notice = null
                        },
                        onEmailNext = {
                            if (validEmail && !signingIn) {
                                email = email.trim()
                                resetEmailStep()
                                emailPasswordStep = true
                            }
                        },
                        onEditEmail = { resetEmailStep() },
                        onEmailSignIn = {
                            if (!signingIn && emailPasswordStep && validEmail && emailPassword.isNotEmpty()) {
                                scope.launch {
                                    signingIn = true
                                    notice = null
                                    try {
                                        signInSucceeded(auth.signInWithEmail(email, emailPassword))
                                    } catch (e: kotlinx.coroutines.CancellationException) {
                                        throw e
                                    } catch (_: Exception) {
                                        emailPassword = ""
                                        notice = context.getString(R.string.account_auth_email_error)
                                    } finally {
                                        signingIn = false
                                    }
                                }
                            }
                        },
                        onQuickSignIn = deviceLogin,
                        onAccepted = { if (!signingIn) acceptedPolicies = it },
                        onLegalLink = onLegalLink,
                        onGoogle = {
                            if (acceptedPolicies && !signingIn) scope.launch {
                                signingIn = true
                                notice = null
                                try {
                                    signInSucceeded(auth.signInWithGoogle(acceptedPolicies))
                                } catch (e: kotlinx.coroutines.CancellationException) {
                                    throw e
                                } catch (e: Exception) {
                                    val code = NativeCommerceAuth.diagnostic(e)
                                    if(code!="GOOGLE_SIGN_IN_CANCELLED") {
                                        notice = context.getString(R.string.account_auth_google_error, code)
                                    }
                                } finally {
                                    signingIn = false
                                }
                            }
                        },
                        onClearError = { notice = null },
                    )
                }
            }
        }
    }
}
