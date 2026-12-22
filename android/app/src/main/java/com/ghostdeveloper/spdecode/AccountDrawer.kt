package com.ghostdeveloper.spdecode

import androidx.activity.compose.BackHandler
import com.ghostdeveloper.spdecode.cloud.CloudNoticePush
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch

/** Reusable profile state powers both drawer and account; no tokens in Compose state. */
@Suppress("UNUSED_PARAMETER")
@Composable
internal fun AccountDrawer(busy:Boolean,onExternalLink:(String)->Unit,
    onLegalLink:(String)->Unit={},
    onCheckoutUrl:(String)->Unit={},
    externalDestination:String?=null,
    onExternalDestinationConsumed:()->Unit={},
    content:@Composable (openMenu:()->Unit)->Unit) {
    val state=rememberDrawerState(DrawerValue.Closed)
    val scope=rememberCoroutineScope()
    val context=LocalContext.current
    val language=context.resources.configuration.locales[0].language
    val local:(String,String)->String={es,en->CommerceI18n.translate(language,es,en)}
    val auth=remember(context){NativeCommerceAuth(context)}
    val user=CommerceSession.user
    var destination by rememberSaveable {mutableStateOf<String?>(null)}
    val mainContentState=rememberSaveableStateHolder()
    var supportUnread by remember {mutableStateOf(0)}
    LaunchedEffect(Unit) {
        auth.restoreCachedIdentity()
        if(auth.sessionToken()!=null&&runCatching{auth.account()}.getOrNull()!=null)
            CloudNoticePush.syncAccount(context)
    }
    // Contador de no leídos de soporte para el badge del menú lateral.
    // Contador ligero (action=unread, con caché breve e invalidación al
    // leer/enviar); nunca descarga la bandeja completa solo para el badge.
    // Con servidor antiguo cae a la bandeja, una vez por apertura.
    suspend fun refreshSupportUnread(){
        if(auth.sessionToken()==null){supportUnread=0;return}
        supportUnread=runCatching{auth.supportUnreadCount()}.getOrDefault(0)
    }
    LaunchedEffect(state.isOpen){
        if(state.isOpen)scope.launch{refreshSupportUnread()}
    }
    BackHandler(state.isOpen && destination==null){scope.launch{state.close()}}
    fun navigate(route:String) {
        if(busy)return
        destination=route
        scope.launch{state.close()}
    }
    // External navigation request from the main content (e.g. "Sign in"
    // from Settings): reuse the existing commerce routes, never a second
    // login flow. Waits out a busy decode instead of dropping the request.
    LaunchedEffect(externalDestination,busy){
        val route=externalDestination ?: return@LaunchedEffect
        if(busy)return@LaunchedEffect
        navigate(route)
        onExternalDestinationConsumed()
    }
    ModalNavigationDrawer(drawerState=state,gesturesEnabled=!busy && destination==null,
        drawerContent={
            ModalDrawerSheet(drawerContainerColor=Color.Black,
                drawerContentColor=Color(0xFFF7F7F7),
                modifier=Modifier.widthIn(max=340.dp)){
                Column(Modifier.fillMaxWidth().padding(24.dp),
                    verticalArrangement=Arrangement.spacedBy(12.dp)){
                    Row(verticalAlignment=Alignment.CenterVertically,
                        horizontalArrangement=Arrangement.spacedBy(13.dp)){
                        CommerceAvatar(user?.avatar,Modifier.size(70.dp))
                        Column(Modifier.weight(1f),verticalArrangement=Arrangement.spacedBy(5.dp)){
                            Text(user?.name?.takeIf{it.isNotBlank()}
                                ?:local("Iniciar sesión","Sign in"),
                                fontSize=20.sp,fontWeight=FontWeight.Bold,maxLines=2)
                            if(user!=null){
                                Text("@"+user.username,color=Color(0xFFB8DCC0),fontSize=13.sp)
                            }else Text(local("Accede a tu cuenta desde la aplicación",
                                "Access your account inside the app"),
                                color=Color(0xFFAAAAAA),fontSize=12.sp)
                        }
                    }
                    if(user!=null){
                        Surface(color=Color(0xFF232D27),shape=RoundedCornerShape(12.dp)){
                            Text(local("Cuenta vinculada a Google","Google-linked account"),
                                color=Color(0xFFB8DCC0),fontSize=12.sp,
                                modifier=Modifier.padding(horizontal=13.dp,vertical=8.dp))
                        }
                    }else Button(onClick={navigate("login")},enabled=!busy,
                        modifier=Modifier.fillMaxWidth(),
                        colors=ButtonDefaults.buttonColors(containerColor=Color.White,
                            contentColor=Color.Black)){
                        Text(local("Iniciar sesión","Sign in"))
                    }
                }
                HorizontalDivider(color=Color(0xFF292929))
                NavigationDrawerItem(selected=false,
                    label={Text(local("Mi cuenta","My account"))},
                    icon={Icon(Icons.Outlined.AccountCircle,null)},
                    onClick={navigate("account")})
                NavigationDrawerItem(selected=false,
                    label={Text(local("Tienda","Store"))},
                    icon={Icon(Icons.Outlined.Storefront,null)},
                    onClick={navigate("store")})
                NavigationDrawerItem(selected=false,
                    label={Text(local("Notificaciones","Notifications"))},
                    icon={Icon(Icons.Outlined.Notifications,null)},
                    onClick={navigate("notifications")})
                NavigationDrawerItem(selected=false,
                    label={Text(local("Actividad","Activity"))},
                    icon={Icon(Icons.Outlined.History,null)},
                    onClick={navigate("activity")})
                // SP-DECODE Arnes history: icon + text only, no NEW badge.
                NavigationDrawerItem(selected=false,
                    label={Text(stringResource(R.string.apk_analysis_title))},
                    icon={Image(painterResource(R.drawable.arnes),null,
                        contentScale=ContentScale.Crop,
                        modifier=Modifier.size(24.dp).clip(CircleShape))},
                    onClick={navigate("analysis-history")})
                NavigationDrawerItem(selected=false,
                    label={
                        Row(verticalAlignment=Alignment.CenterVertically,
                            horizontalArrangement=Arrangement.spacedBy(8.dp)){
                            Text(local("Soporte técnico","Technical support"))
                            if(supportUnread>0)Box(
                                Modifier.background(Color(0xFFF7F7F7),
                                    RoundedCornerShape(50))
                                    .padding(horizontal=7.dp,vertical=2.dp),
                                contentAlignment=Alignment.Center){
                                Text(if(supportUnread>99)"99+"
                                    else supportUnread.toString(),
                                    color=Color.Black,fontSize=11.sp,
                                    fontWeight=FontWeight.Bold,maxLines=1)
                            }
                        }
                    },
                    icon={Icon(Icons.Outlined.SupportAgent,null)},
                    onClick={navigate("support")})
                NavigationDrawerItem(selected=false,
                    label={Text(local("Reportar un error","Report an issue"))},
                    icon={Icon(Icons.Outlined.BugReport,null)},
                    onClick={navigate("report")})
                if(user!=null) {
                    NavigationDrawerItem(selected=false,label={Text(local("Compras","Orders"))},
                        icon={Icon(Icons.Outlined.ReceiptLong,null)},onClick={navigate("orders")})
                    NavigationDrawerItem(selected=false,label={Text("API")},
                        icon={Icon(Icons.Outlined.Key,null)},onClick={navigate("api")})
                    NavigationDrawerItem(selected=false,label={Text(local("Seguridad","Security"))},
                        icon={Icon(Icons.Outlined.Security,null)},onClick={navigate("security")})
                    HorizontalDivider(color=Color(0xFF292929))
                    NavigationDrawerItem(selected=false,label={Text(local("Cerrar sesión","Sign out"))},
                        icon={Icon(Icons.Outlined.Logout,null)},
                        onClick={
                            if(!busy) scope.launch {
                                runCatching{auth.signOut()}
                                destination="login"
                                state.close()
                            }
                        })
                }
            }
        }){
        val route=destination
        if(route==null) {
            mainContentState.SaveableStateProvider("main") {
                content {if(!busy)scope.launch{state.open()}}
            }
        } else {
            val fromLanguageHelp=route=="language-help-login"
            val exit:()->Unit={destination=null}
            NativeCommerceScreens(
                start=if(fromLanguageHelp) "login" else route,
                onExit=exit,
                onLegalLink=onLegalLink,
                onCheckoutUrl=onCheckoutUrl,
                onSignedIn=if(fromLanguageHelp) exit else null,
            )
        }
    }
}
