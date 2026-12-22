package com.ghostdeveloper.spdecode

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.graphics.Matrix
import android.graphics.Paint
import android.media.ExifInterface
import android.net.Uri
import android.util.Base64
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.rememberTransformableState
import androidx.compose.foundation.gestures.transformable
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.LinkAnnotation
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withLink
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import kotlin.math.max
import kotlin.math.roundToInt
import java.text.DateFormat
import java.time.Instant
import java.util.Date
import java.util.Locale
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.UUID

// AMOLED exacto del tema global (SpDecodeAmoledTheme): nada de la paleta
// azul petróleo/cian antigua. Verde solo para el chip "Respondido".
private val supportText=Color(0xFFF7F7F7)
private val supportMuted=Color(0xFFABABAB)
private val supportPanel=Color(0xFF242424)
private val supportElevated=Color(0xFF2A2A2A)
private val supportBorder=Color(0xFF525252)
private val supportGreen=Color(0xFF38A36D)
private val supportAmber=Color(0xFFE0B563)
private val supportError=Color(0xFFFF8585)
private val supportOutgoing=Color(0xFF2A2A2A)
private val supportIncoming=Color(0xFF242424)
private val supportInboxPanel=Color(0xFF171717)

private fun publicAgentText(agent:JSONObject?,key:String):String? =
    agent?.optString(key)?.trim()?.takeUnless{it.isBlank()||it=="null"}

/** Assigned support identity, independent of who wrote the last message. */
private fun conversationAgent(thread:JSONObject?):JSONObject? {
    thread?.optJSONObject("agent")?.let{return it}
    val messages=thread?.optJSONArray("messages")?:return null
    for(n in messages.length()-1 downTo 0){
        val message=messages.optJSONObject(n)
        if(message?.optString("sender")=="admin")return message.optJSONObject("agent")
    }
    return null
}

private fun conversationTime(input:String,language:String):String = runCatching {
    val zone=ZoneId.systemDefault()
    val at=Instant.parse(input).atZone(zone)
    val now=Instant.now().atZone(zone)
    when {
        at.toLocalDate()==now.toLocalDate()->DateFormat.getTimeInstance(DateFormat.SHORT,
            Locale.forLanguageTag(language)).format(Date.from(at.toInstant()))
        at.year==now.year->at.format(DateTimeFormatter.ofPattern("d MMM",Locale.forLanguageTag(language)))
        else->DateFormat.getDateInstance(DateFormat.SHORT,Locale.forLanguageTag(language))
            .format(Date.from(at.toInstant()))
    }
}.getOrDefault("")

private fun parseIsoMs(input:String):Long? = runCatching{
    Instant.parse(input).toEpochMilli()
}.getOrNull()

private fun chatTime(input:String,full:Boolean=false):String = runCatching{
    val date=Date.from(Instant.parse(input))
    if(full)DateFormat.getDateTimeInstance(DateFormat.SHORT,DateFormat.SHORT).format(date)
    else DateFormat.getTimeInstance(DateFormat.SHORT).format(date)
}.getOrDefault("")

private fun chatDateKey(value:String):String=runCatching{
    Instant.parse(value).atZone(ZoneId.systemDefault()).toLocalDate().toString()
}.getOrDefault("")

private fun linkified(text:String):AnnotatedString{
    val builder=AnnotatedString.Builder()
    val regex=Regex("https?://[^\\s]+")
    var last=0
    regex.findAll(text).forEach{match->
        if(match.range.first>last)
            builder.append(text.substring(last,match.range.first))
        builder.withLink(LinkAnnotation.Url(match.value)){
            withStyle(SpanStyle(textDecoration=TextDecoration.Underline)){
                append(match.value)
            }
        }
        last=match.range.last+1
    }
    if(last<text.length)builder.append(text.substring(last))
    return builder.toAnnotatedString()
}

private data class PendingMsg(val key:String,val text:String,val atMs:Long,
    val failed:Boolean=false,val image:Bitmap?=null,
    val attachment:SupportImageAttachment?=null,val imageSizeBytes:Int=0)

/** Captura elegida y ya comprimida, lista para previsualizar y enviar. */
private data class PreparedImage(val bitmap:Bitmap,
    val attachment:SupportImageAttachment,val sizeBytes:Int)

/** Metadatos del adjunto tal como los devuelve el listado del servidor:
 * attachment {id,mimeType,size,width,height,url} con url relativa. */
private data class AttachmentMeta(val id:String,val mimeType:String,
    val size:Long,val width:Int,val height:Int,val url:String){
    val cacheKey:String get()=id.ifBlank{url}
}

private fun attachmentMeta(row:JSONObject):AttachmentMeta?{
    val attachment=row.optJSONObject("attachment")?:return null
    val url=attachment.optString("url").trim()
    if(url.isBlank()||url=="null")return null
    return AttachmentMeta(
        id=attachment.optString("id").trim(),
        mimeType=attachment.optString("mimeType").trim(),
        size=attachment.optLong("size",attachment.optLong("byteSize",0L)),
        width=attachment.optInt("width",0),
        height=attachment.optInt("height",0),
        url=url)
}

private const val SUPPORT_IMAGE_MAX_DIMENSION=1600
private const val SUPPORT_IMAGE_MAX_BYTES=1_500_000

private fun sampleSize(width:Int,height:Int,maxDimension:Int):Int{
    var sample=1
    while(max(width,height)/(sample*2)>=maxDimension)sample*=2
    return sample
}

private fun scaleToMax(bitmap:Bitmap,maxDimension:Int):Bitmap{
    val longest=max(bitmap.width,bitmap.height)
    if(longest<=maxDimension)return bitmap
    val ratio=maxDimension.toFloat()/longest
    val scaled=Bitmap.createScaledBitmap(bitmap,
        max(1,(bitmap.width*ratio).roundToInt()),
        max(1,(bitmap.height*ratio).roundToInt()),true)
    if(scaled!==bitmap)bitmap.recycle()
    return scaled
}

/** JPEG sobre fondo blanco: una captura con transparencia no sale negra. */
private fun compressJpeg(bitmap:Bitmap,quality:Int):ByteArray{
    val source=if(bitmap.hasAlpha()){
        val flat=Bitmap.createBitmap(bitmap.width,bitmap.height,
            Bitmap.Config.ARGB_8888)
        Canvas(flat).apply{
            drawColor(android.graphics.Color.WHITE)
            drawBitmap(bitmap,0f,0f,Paint(Paint.FILTER_BITMAP_FLAG))
        }
        flat
    }else bitmap
    val output=ByteArrayOutputStream()
    source.compress(Bitmap.CompressFormat.JPEG,quality,output)
    if(source!==bitmap)source.recycle()
    return output.toByteArray()
}

/**
 * Lee la foto elegida, respeta su orientación EXIF, la reduce a
 * ~1600 px como máximo y la deja en JPEG de <~1,5 MB bajando calidad
 * y, si aún pesa, tamaño. Corre fuera del hilo principal.
 */
private fun prepareSupportImage(context:Context,uri:Uri):PreparedImage{
    val resolver=context.contentResolver
    val bounds=BitmapFactory.Options().apply{inJustDecodeBounds=true}
    resolver.openInputStream(uri)?.use{
        BitmapFactory.decodeStream(it,null,bounds)
    }?:throw IllegalStateException("IMAGE_UNREADABLE")
    if(bounds.outWidth<=0||bounds.outHeight<=0)
        throw IllegalStateException("IMAGE_UNREADABLE")
    val options=BitmapFactory.Options().apply{
        inSampleSize=sampleSize(bounds.outWidth,bounds.outHeight,
            SUPPORT_IMAGE_MAX_DIMENSION)
        inPreferredConfig=Bitmap.Config.ARGB_8888
    }
    var bitmap=resolver.openInputStream(uri)?.use{
        BitmapFactory.decodeStream(it,null,options)
    }?:throw IllegalStateException("IMAGE_UNREADABLE")
    // Orientación EXIF (fotos de cámara/galería giradas).
    val orientation=runCatching{
        resolver.openInputStream(uri)?.use{stream->
            ExifInterface(stream).getAttributeInt(
                ExifInterface.TAG_ORIENTATION,ExifInterface.ORIENTATION_NORMAL)
        }
    }.getOrNull()?:ExifInterface.ORIENTATION_NORMAL
    val matrix=Matrix()
    when(orientation){
        ExifInterface.ORIENTATION_ROTATE_90->matrix.postRotate(90f)
        ExifInterface.ORIENTATION_ROTATE_180->matrix.postRotate(180f)
        ExifInterface.ORIENTATION_ROTATE_270->matrix.postRotate(270f)
        ExifInterface.ORIENTATION_FLIP_HORIZONTAL->matrix.postScale(-1f,1f)
        ExifInterface.ORIENTATION_FLIP_VERTICAL->matrix.postScale(1f,-1f)
        ExifInterface.ORIENTATION_TRANSPOSE->{
            matrix.postRotate(90f);matrix.postScale(-1f,1f)
        }
        ExifInterface.ORIENTATION_TRANSVERSE->{
            matrix.postRotate(270f);matrix.postScale(-1f,1f)
        }
    }
    if(!matrix.isIdentity){
        val rotated=Bitmap.createBitmap(bitmap,0,0,bitmap.width,bitmap.height,
            matrix,true)
        if(rotated!==bitmap)bitmap.recycle()
        bitmap=rotated
    }
    bitmap=scaleToMax(bitmap,SUPPORT_IMAGE_MAX_DIMENSION)
    var quality=85
    var bytes=compressJpeg(bitmap,quality)
    while(bytes.size>SUPPORT_IMAGE_MAX_BYTES&&quality>40){
        quality-=10
        bytes=compressJpeg(bitmap,quality)
    }
    while(bytes.size>SUPPORT_IMAGE_MAX_BYTES&&
        max(bitmap.width,bitmap.height)>320){
        bitmap=scaleToMax(bitmap,
            (max(bitmap.width,bitmap.height)*0.8f).roundToInt())
        bytes=compressJpeg(bitmap,quality)
    }
    if(bytes.size>SUPPORT_IMAGE_MAX_BYTES){
        bitmap.recycle()
        throw IllegalStateException("IMAGE_TOO_LARGE")
    }
    return PreparedImage(bitmap,
        SupportImageAttachment("image/jpeg",
            Base64.encodeToString(bytes,Base64.NO_WRAP)),
        bytes.size)
}

/** Decodifica bytes descargados acotando memoria (máx. ~1600 px). */
private fun decodeSupportImage(bytes:ByteArray):Bitmap?{
    val bounds=BitmapFactory.Options().apply{inJustDecodeBounds=true}
    BitmapFactory.decodeByteArray(bytes,0,bytes.size,bounds)
    if(bounds.outWidth<=0||bounds.outHeight<=0)return null
    val options=BitmapFactory.Options().apply{
        inSampleSize=sampleSize(bounds.outWidth,bounds.outHeight,
            SUPPORT_IMAGE_MAX_DIMENSION)
        inPreferredConfig=Bitmap.Config.ARGB_8888
    }
    return BitmapFactory.decodeByteArray(bytes,0,bytes.size,options)
}

@Composable
private fun UnreadPill(count:Int){
    if(count<=0)return
    Box(Modifier.background(supportText,RoundedCornerShape(50))
        .padding(horizontal=8.dp,vertical=3.dp),
        contentAlignment=Alignment.Center){
        Text(if(count>99)"99+" else count.toString(),color=Color.Black,
            fontSize=11.sp,fontWeight=FontWeight.Bold,maxLines=1)
    }
}

@Composable
private fun ChatDayDivider(input:String,language:String){
    val label=runCatching{
        DateFormat.getDateInstance(DateFormat.MEDIUM,Locale.forLanguageTag(language))
            .format(Date.from(Instant.parse(input)))
    }.getOrDefault("")
    if(label.isNotEmpty()){
        Row(Modifier.fillMaxWidth().padding(horizontal=12.dp,vertical=16.dp),
            verticalAlignment=Alignment.CenterVertically,
            horizontalArrangement=Arrangement.spacedBy(12.dp)){
            HorizontalDivider(modifier=Modifier.weight(1f),color=supportBorder)
            Text(label,color=supportMuted,fontSize=11.sp,
                modifier=Modifier.background(supportPanel,RoundedCornerShape(50))
                    .border(.6.dp,supportBorder,RoundedCornerShape(50))
                    .padding(horizontal=13.dp,vertical=7.dp))
            HorizontalDivider(modifier=Modifier.weight(1f),color=supportBorder)
        }
    }
}

@Composable
private fun StatusChip(status:String,language:String){
    val label=when(status){
        "answered"->CommerceI18n.translate(language,"Respondido","Answered")
        "closed"->CommerceI18n.translate(language,"Cerrado","Closed")
        else->CommerceI18n.translate(language,"Pendiente","Pending")
    }
    val tint=when(status){
        "answered"->supportGreen
        "closed"->supportMuted
        else->supportAmber
    }
    val shape=RoundedCornerShape(50)
    Row(Modifier.background(supportPanel,shape).border(.8.dp,supportBorder,shape)
        .padding(horizontal=10.dp,vertical=7.dp),
        verticalAlignment=Alignment.CenterVertically,
        horizontalArrangement=Arrangement.spacedBy(6.dp)){
        Box(Modifier.size(6.dp).background(tint,CircleShape))
        Text(label,color=tint,fontWeight=FontWeight.SemiBold,fontSize=10.sp,
            maxLines=1)
    }
}

/**
 * Imagen de un adjunto: se descarga con la sesión (url relativa
 * autenticada) y queda en la caché de memoria de la pantalla.
 * Tocar amplía; si falla, tocar reintenta.
 */
@Composable
private fun SupportAttachmentImage(meta:AttachmentMeta,language:String,
    auth:NativeCommerceAuth,cache:MutableMap<String,Bitmap>,
    onOpen:(Bitmap)->Unit){
    val key=meta.cacheKey
    var bitmap by remember(key){mutableStateOf(cache[key])}
    var failed by remember(key){mutableStateOf(false)}
    var retryTick by remember(key){mutableStateOf(0)}
    LaunchedEffect(key,retryTick){
        if(bitmap!=null)return@LaunchedEffect
        failed=false
        try{
            val bytes=auth.downloadSupportAttachment(meta.url)
            val decoded=withContext(Dispatchers.Default){
                decodeSupportImage(bytes)
            }?:throw IllegalStateException("IMAGE_UNREADABLE")
            // Caché de memoria acotada: fuera las más antiguas.
            while(cache.size>=24)cache.remove(cache.keys.first())
            cache[key]=decoded
            bitmap=decoded
        }catch(e:CancellationException){throw e}
        catch(_:Exception){failed=true}
    }
    val ratio=if(meta.width>0&&meta.height>0)
        meta.width.toFloat()/meta.height.toFloat() else 4f/3f
    val height=(240f/ratio).coerceIn(140f,320f).dp
    val shape=RoundedCornerShape(14.dp)
    Box(Modifier.width(240.dp).height(height)
        .clip(shape).background(supportElevated)
        .border(.8.dp,supportBorder,shape)
        .clickable{
            val current=bitmap
            if(current!=null)onOpen(current)
            else if(failed)retryTick++
        },
        contentAlignment=Alignment.Center){
        val current=bitmap
        when{
            current!=null->Image(current.asImageBitmap(),
                contentDescription=CommerceI18n.translate(language,
                    "Captura adjunta","Attached screenshot"),
                modifier=Modifier.fillMaxSize(),
                contentScale=ContentScale.Crop)
            failed->Column(horizontalAlignment=Alignment.CenterHorizontally,
                verticalArrangement=Arrangement.spacedBy(8.dp),
                modifier=Modifier.padding(16.dp)){
                Icon(Icons.Outlined.BrokenImage,null,tint=supportMuted,
                    modifier=Modifier.size(28.dp))
                Text(CommerceI18n.translate(language,
                    "No se pudo cargar la imagen. Toca para reintentar.",
                    "Could not load the image. Tap to retry."),
                    color=supportMuted,fontSize=11.sp,lineHeight=16.sp)
            }
            else->Column(horizontalAlignment=Alignment.CenterHorizontally,
                verticalArrangement=Arrangement.spacedBy(8.dp)){
                CircularProgressIndicator(color=supportText,strokeWidth=2.dp,
                    modifier=Modifier.size(22.dp))
                Text(CommerceI18n.translate(language,
                    "Cargando imagen…","Loading image…"),
                    color=supportMuted,fontSize=11.sp)
            }
        }
    }
}

/** Visor simple a pantalla completa: pellizcar para ampliar, tocar X cierra. */
@Composable
private fun SupportImageViewer(bitmap:Bitmap,language:String,
    onClose:()->Unit){
    var scale by remember(bitmap){mutableFloatStateOf(1f)}
    var offset by remember(bitmap){mutableStateOf(Offset.Zero)}
    val transform=rememberTransformableState{zoom,pan,_->
        scale=(scale*zoom).coerceIn(1f,5f)
        offset=if(scale<=1f)Offset.Zero else offset+pan
    }
    Dialog(onDismissRequest=onClose,
        properties=DialogProperties(usePlatformDefaultWidth=false)){
        Box(Modifier.fillMaxSize().background(Color.Black)){
            Image(bitmap.asImageBitmap(),
                contentDescription=CommerceI18n.translate(language,
                    "Captura adjunta","Attached screenshot"),
                modifier=Modifier.fillMaxSize()
                    .transformable(transform)
                    .graphicsLayer(scaleX=scale,scaleY=scale,
                        translationX=offset.x,translationY=offset.y),
                contentScale=ContentScale.Fit)
            IconButton(onClick=onClose,
                modifier=Modifier.align(Alignment.TopEnd).padding(12.dp)
                    .background(supportPanel,CircleShape)){
                Icon(Icons.Outlined.Close,
                    CommerceI18n.translate(language,"Cerrar","Close"),
                    tint=supportText)
            }
        }
    }
}

/** Burbuja de Yamada: avatar y nombre solo en la primera del grupo. */
@Composable
private fun AgentBubble(row:JSONObject,language:String,showAvatar:Boolean,
    showName:Boolean,auth:NativeCommerceAuth,
    imageCache:MutableMap<String,Bitmap>,onOpenImage:(Bitmap)->Unit){
    val agent=row.optJSONObject("agent")
    val avatar=publicAgentText(agent,"avatar")
    val shape=RoundedCornerShape(topStart=20.dp,topEnd=20.dp,
        bottomStart=6.dp,bottomEnd=20.dp)
    Row(Modifier.fillMaxWidth().padding(horizontal=10.dp,vertical=3.dp),
        verticalAlignment=Alignment.Bottom,
        horizontalArrangement=Arrangement.Start){
        Box(Modifier.width(40.dp).padding(end=8.dp,bottom=3.dp),
            contentAlignment=Alignment.Center){
            if(showAvatar)CommerceAvatar(avatar,Modifier.size(32.dp))
        }
        Column(Modifier.widthIn(min=90.dp,max=292.dp)
            .background(supportIncoming,shape)
            .border(.8.dp,supportBorder,shape)
            .padding(horizontal=14.dp,vertical=11.dp),
            verticalArrangement=Arrangement.spacedBy(7.dp)){
            if(showName)Text(
                (publicAgentText(agent,"name")?:"Yamada")+" · "+
                CommerceI18n.translate(language,"Asistente","Assistant"),
                color=supportText,fontSize=11.sp,fontWeight=FontWeight.SemiBold,
                maxLines=2)
            attachmentMeta(row)?.let{meta->
                SupportAttachmentImage(meta,language,auth,imageCache,onOpenImage)
            }
            if(row.optString("text").isNotBlank())SelectionContainer{
                Text(linkified(row.optString("text")),color=supportText,
                    fontSize=14.sp,lineHeight=21.sp)
            }
            Text(chatTime(row.optString("at")),color=supportMuted,
                fontSize=10.sp,modifier=Modifier.align(Alignment.End))
        }
    }
}

@Composable
private fun OwnBubble(row:JSONObject,language:String,read:Boolean,
    auth:NativeCommerceAuth,imageCache:MutableMap<String,Bitmap>,
    onOpenImage:(Bitmap)->Unit){
    val shape=RoundedCornerShape(topStart=20.dp,topEnd=20.dp,
        bottomStart=20.dp,bottomEnd=6.dp)
    Row(Modifier.fillMaxWidth().padding(horizontal=10.dp,vertical=3.dp),
        verticalAlignment=Alignment.Bottom,
        horizontalArrangement=Arrangement.End){
        Column(Modifier.widthIn(min=90.dp,max=292.dp)
            .background(supportOutgoing,shape)
            .border(.8.dp,supportBorder,shape)
            .padding(horizontal=14.dp,vertical=11.dp),
            verticalArrangement=Arrangement.spacedBy(7.dp)){
            attachmentMeta(row)?.let{meta->
                SupportAttachmentImage(meta,language,auth,imageCache,onOpenImage)
            }
            if(row.optString("text").isNotBlank())SelectionContainer{
                Text(linkified(row.optString("text")),color=supportText,
                    fontSize=14.sp,lineHeight=21.sp)
            }
            Row(Modifier.align(Alignment.End),
                verticalAlignment=Alignment.CenterVertically,
                horizontalArrangement=Arrangement.spacedBy(4.dp)){
                Text(chatTime(row.optString("at")),color=supportMuted,fontSize=10.sp)
                if(read){
                    Icon(Icons.Outlined.DoneAll,null,tint=supportText,
                        modifier=Modifier.size(14.dp))
                    Text(CommerceI18n.translate(language,"Leído","Read"),
                        color=supportText,fontSize=10.sp)
                }else{
                    Icon(Icons.Outlined.Check,null,tint=supportMuted,
                        modifier=Modifier.size(14.dp))
                    Text(CommerceI18n.translate(language,"Enviado","Sent"),
                        color=supportMuted,fontSize=10.sp)
                }
            }
        }
    }
}

@Composable
private fun PendingBubble(pending:PendingMsg,language:String,
    onOpenImage:(Bitmap)->Unit,onRetry:()->Unit){
    val shape=RoundedCornerShape(topStart=20.dp,topEnd=20.dp,
        bottomStart=20.dp,bottomEnd=6.dp)
    Row(Modifier.fillMaxWidth().padding(horizontal=10.dp,vertical=3.dp),
        verticalAlignment=Alignment.Bottom,
        horizontalArrangement=Arrangement.End){
        Column(Modifier.widthIn(min=90.dp,max=292.dp)
            .background(supportOutgoing,shape)
            .border(.8.dp,
                if(pending.failed)supportError else supportBorder,shape)
            .clickable(enabled=pending.failed){onRetry()}
            .padding(horizontal=14.dp,vertical=11.dp),
            verticalArrangement=Arrangement.spacedBy(7.dp)){
            pending.image?.let{image->
                Image(image.asImageBitmap(),
                    contentDescription=CommerceI18n.translate(language,
                        "Captura adjunta","Attached screenshot"),
                    modifier=Modifier.width(240.dp).heightIn(max=320.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .clickable(enabled=!pending.failed){onOpenImage(image)},
                    contentScale=ContentScale.Crop)
            }
            if(pending.text.isNotBlank())
                Text(pending.text,color=supportText,fontSize=14.sp,lineHeight=21.sp)
            Row(Modifier.align(Alignment.End),
                verticalAlignment=Alignment.CenterVertically,
                horizontalArrangement=Arrangement.spacedBy(4.dp)){
                if(pending.failed){
                    Text(CommerceI18n.translate(language,
                        "No enviado — tocar para reintentar",
                        "Not sent — tap to retry"),
                        color=supportError,fontSize=10.sp)
                }else{
                    Icon(Icons.Outlined.Schedule,null,tint=supportMuted,
                        modifier=Modifier.size(13.dp))
                    Text(CommerceI18n.translate(language,"Enviando…","Sending…"),
                        color=supportMuted,fontSize=10.sp)
                }
            }
        }
    }
}

@Composable
private fun WelcomeBubble(language:String){
    val shape=RoundedCornerShape(topStart=20.dp,topEnd=20.dp,
        bottomStart=6.dp,bottomEnd=20.dp)
    Row(Modifier.fillMaxWidth().padding(horizontal=10.dp,vertical=3.dp),
        verticalAlignment=Alignment.Bottom,
        horizontalArrangement=Arrangement.Start){
        Box(Modifier.width(40.dp).padding(end=8.dp,bottom=3.dp),
            contentAlignment=Alignment.Center){
            CommerceAvatar(null,Modifier.size(32.dp))
        }
        Column(Modifier.widthIn(min=90.dp,max=292.dp)
            .background(supportIncoming,shape)
            .border(.8.dp,supportBorder,shape)
            .padding(horizontal=14.dp,vertical=11.dp),
            verticalArrangement=Arrangement.spacedBy(7.dp)){
            Text(CommerceI18n.translate(language,"Yamada","Yamada")+" · "+
                CommerceI18n.translate(language,"Asistente","Assistant"),
                color=supportText,fontSize=11.sp,fontWeight=FontWeight.SemiBold)
            Text(CommerceI18n.translate(language,
                "Hola, soy Yamada. Cuéntame qué problema tienes con la app y te ayudo.",
                "Hello, I'm Yamada. Tell me what problem you have with the app and I'll help you."),
                color=supportText,fontSize=14.sp,lineHeight=21.sp)
        }
    }
}

private sealed interface ChatItem{
    data class Day(val at:String):ChatItem
    data class Server(val row:JSONObject):ChatItem
    data class Local(val pending:PendingMsg):ChatItem
    data object Welcome:ChatItem
}

@Composable
internal fun CommerceSupportPage(language:String,auth:NativeCommerceAuth,
    report:Boolean,onSignIn:()->Unit,onExit:()->Unit){
    val t:(String,String)->String={es,en->CommerceI18n.translate(language,es,en)}
    val scope=rememberCoroutineScope()
    val category=if(report)"apk" else "technical"
    var inbox by remember{mutableStateOf<JSONObject?>(null)}
    // Differential sync cursor from the last full inbox / delta. Null until
    // the first full load; the long-poll loop continues from here.
    var cursor by remember{mutableStateOf<String?>(null)}
    var syncSupported by remember{
        mutableStateOf<Boolean?>(NativeCommerceAuth.supportSyncSupported)}
    var loadError by remember{mutableStateOf(false)}
    var loadTick by remember{mutableStateOf(0)}
    var activeId by remember{mutableStateOf("")}
    var newChat by remember{mutableStateOf(false)}
    var autoRouted by remember{mutableStateOf(false)}
    var text by remember{mutableStateOf("")}
    var busy by remember{mutableStateOf(false)}
    var error by remember{mutableStateOf<String?>(null)}
    var pending by remember{mutableStateOf(listOf<PendingMsg>())}
    var locallyRead by remember{mutableStateOf(setOf<String>())}
    var markedRead by remember{mutableStateOf(setOf<String>())}
    var suspensionUntilMs by remember{mutableStateOf<Long?>(null)}
    var suspensionUntilIso by remember{mutableStateOf<String?>(null)}
    var search by remember{mutableStateOf("")}
    var filter by remember{mutableStateOf("all")}
    var nowMs by remember{mutableStateOf(System.currentTimeMillis())}
    val scroll=rememberLazyListState()
    val context=LocalContext.current
    var selectedImage by remember{mutableStateOf<PreparedImage?>(null)}
    var preparingImage by remember{mutableStateOf(false)}
    var enlargedImage by remember{mutableStateOf<Bitmap?>(null)}
    // Caché de memoria de capturas descargadas (solo esta pantalla).
    val imageCache=remember{mutableStateMapOf<String,Bitmap>()}
    val imagePicker=rememberLauncherForActivityResult(
        ActivityResultContracts.PickVisualMedia()){uri->
        if(uri!=null){
            preparingImage=true
            error=null
            scope.launch{
                try{
                    selectedImage=withContext(Dispatchers.IO){
                        prepareSupportImage(context,uri)
                    }
                }catch(e:CancellationException){throw e}
                catch(_:Exception){
                    error=t("No se pudo preparar la imagen. Prueba con otra captura.",
                        "Could not prepare the image. Try another screenshot.")
                }finally{preparingImage=false}
            }
        }
    }

    // Reloj para la cuenta atrás de la suspensión (se reactiva sola a cero).
    LaunchedEffect(Unit){
        while(isActive){
            nowMs=System.currentTimeMillis()
            delay(1_000)
        }
    }
    val suspended=suspensionUntilMs!=null && suspensionUntilMs!!>nowMs
    val suspendedUntilText=suspensionUntilIso?.let{chatTime(it)} ?: ""
    val remainingMs=(suspensionUntilMs?:nowMs)-nowMs
    val countdown="%02d:%02d".format((remainingMs/60_000).coerceAtLeast(0),
        ((remainingMs/1_000)%60).coerceAtLeast(0))

    fun noteCursor(json:JSONObject){
        val next=json.optString("cursor").ifBlank{json.optString("nextCursor")}
        if(next.isNotBlank()&&next!="null")cursor=next
    }
    fun applySuspensionField(json:JSONObject){
        // El servidor es la autoridad del anti-spam: si el payload trae el
        // campo suspension, su valor manda; si no lo trae (servidor antiguo),
        // se conserva el estado local fijado por el 429 SUPPORT_SUSPENDED.
        if(json.has("suspension")){
            val suspension=json.optJSONObject("suspension")
            val until=suspension?.optString("suspendedUntil")?.takeIf{it.isNotBlank()}
            suspensionUntilIso=until
            suspensionUntilMs=until?.let{parseIsoMs(it)}
        }
    }
    /** Full inbox download: initial load, manual retry and old-server
     * fallback only. Real-time updates arrive via differential sync. */
    suspend fun refreshInbox():JSONObject?{
        val fresh=auth.supportInbox()
        inbox=fresh
        loadError=false
        noteCursor(fresh)
        applySuspensionField(fresh)
        return fresh
    }
    fun applySuspension(untilIso:String?){
        val until=untilIso?.takeIf{it.isNotBlank()}
        suspensionUntilIso=until
        suspensionUntilMs=until?.let{parseIsoMs(it)}
            ?: (System.currentTimeMillis()+3_600_000)
        if(until==null)suspensionUntilIso=
            Instant.ofEpochMilli(suspensionUntilMs!!).toString()
        // No full inbox reload: the sync delta carries the suspension state.
    }
    fun mergeMessages(thread:JSONObject,incoming:JSONArray):Boolean{
        val existing=thread.optJSONArray("messages")?:JSONArray()
        val rows=(0 until existing.length()).mapNotNull{existing.optJSONObject(it)}
            .toMutableList()
        var changed=false
        for(n in 0 until incoming.length()){
            val message=incoming.optJSONObject(n)?:continue
            val id=message.optString("id")
            val index=rows.indexOfFirst{it.optString("id")==id&&id.isNotBlank()}
            if(index>=0){
                if(rows[index].toString()!=message.toString()){
                    rows[index]=message;changed=true
                }
                continue
            }
            // A server echo replaces the synthetic local copy inserted when
            // an old server answered a send without the created message.
            if(message.optString("sender")=="user"){
                val synthetic=rows.indexOfFirst{
                    it.optString("id").startsWith("local-") &&
                    it.optString("text")==message.optString("text")}
                if(synthetic>=0)rows.removeAt(synthetic)
            }
            rows+=message;changed=true
            if(message.optString("sender")=="admin"){
                val threadId=thread.optString("id")
                if(threadId==activeId){
                    // Viewing it: keep the badge clear and re-mark read on
                    // the server (one light POST, no inbox download).
                    locallyRead=locallyRead+threadId
                    if(threadId in markedRead){
                        markedRead=markedRead-threadId
                        scope.launch{
                            runCatching{auth.markSupportThreadRead(threadId)}
                                .onSuccess{noteCursor(it)}
                        }
                        markedRead=markedRead+threadId
                    }
                }else{
                    locallyRead=locallyRead-threadId
                    markedRead=markedRead-threadId
                }
            }
        }
        if(changed){
            rows.sortBy{parseIsoMs(it.optString("at"))?:0L}
            val merged=JSONArray()
            rows.forEach{merged.put(it)}
            thread.put("messages",merged)
        }
        return changed
    }
    /**
     * Apply a differential delta (sync response or a send/open/read response
     * carrying thread/message) over the current inbox. Only changed threads
     * and new messages travel; the full bandeja is never re-downloaded.
     * Returns true when visible state changed.
     */
    fun applyDelta(delta:JSONObject):Boolean{
        noteCursor(delta)
        applySuspensionField(delta)
        if(delta.optBoolean("reset",false)||delta.optBoolean("full",false)){
            if(delta.has("threads")){inbox=delta;loadError=false;return true}
            return false
        }
        val current=inbox
        if(current==null){
            if(delta.has("threads")){inbox=delta;loadError=false;return true}
            return false
        }
        val copy=JSONObject(current.toString())
        val threads=copy.optJSONArray("threads")?:JSONArray().also{copy.put("threads",it)}
        fun findThread(id:String):JSONObject?{
            for(i in 0 until threads.length()){
                val thread=threads.optJSONObject(i)?:continue
                if(thread.optString("id")==id)return thread
            }
            return null
        }
        var changed=false
        val summaries=mutableListOf<JSONObject>()
        delta.optJSONArray("threads")?.let{array->
            for(i in 0 until array.length())
                array.optJSONObject(i)?.let{summaries+=it}
        }
        delta.optJSONObject("thread")?.let{summaries+=it}
        val summaryIds=summaries.map{it.optString("id")}.toSet()
        // New messages first, then authoritative thread summaries (unread,
        // status, last_message_at, agentOnline) overlay them.
        val incoming=mutableListOf<JSONObject>()
        delta.optJSONArray("messages")?.let{array->
            for(i in 0 until array.length())
                array.optJSONObject(i)?.let{incoming+=it}
        }
        delta.optJSONObject("message")?.let{incoming+=it}
        for(message in incoming){
            val threadId=message.optString("threadId")
                .ifBlank{message.optString("thread_id")}
                .ifBlank{activeId}
            if(threadId.isBlank())continue
            var thread=findThread(threadId)
            if(thread==null){
                thread=JSONObject().put("id",threadId).put("status","open")
                    .put("unread",0).put("messages",JSONArray())
                threads.put(thread);changed=true
            }
            val single=JSONArray().put(message)
            if(mergeMessages(thread,single)){
                changed=true
                val at=message.optString("at")
                if(at.isNotBlank()&&(parseIsoMs(at)?:0L)>=
                    (parseIsoMs(thread.optString("last_message_at"))?:0L))
                    thread.put("last_message_at",at)
                // Without a summary, count admin messages as unread locally;
                // with one, the summary below is authoritative.
                if(threadId !in summaryIds &&
                    message.optString("sender")=="admin" && threadId!=activeId)
                    thread.put("unread",thread.optInt("unread",0)+1)
            }
        }
        for(summary in summaries){
            val id=summary.optString("id")
            if(id.isBlank())continue
            var thread=findThread(id)
            if(thread==null){
                thread=JSONObject().put("messages",JSONArray())
                threads.put(thread);changed=true
            }
            val keys=summary.keys()
            while(keys.hasNext()){
                val key=keys.next()
                if(key=="messages")continue
                var value=summary.opt(key)
                // Never let a summary without a resolved avatar erase the
                // agent avatar already on screen.
                if(key=="agent"){
                    val incoming=value as? JSONObject
                    val existingAgent=thread.optJSONObject("agent")
                    if(incoming!=null&&existingAgent!=null&&
                        incoming.optString("avatar").isBlank()&&
                        existingAgent.optString("avatar").isNotBlank()&&
                        existingAgent.optString("avatar")!="null"){
                        value=JSONObject(incoming.toString())
                            .put("avatar",existingAgent.optString("avatar"))
                    }
                }
                if(thread.opt(key)?.toString()!=value?.toString()){
                    thread.put(key,value);changed=true
                }
            }
            summary.optJSONArray("messages")?.let{
                if(mergeMessages(thread,it))changed=true
            }
        }
        delta.optJSONArray("deletedThreadIds")?.let{array->
            val gone=(0 until array.length()).map{array.optString(it)}.toSet()
            if(gone.isNotEmpty()){
                val kept=JSONArray()
                for(i in 0 until threads.length()){
                    val thread=threads.optJSONObject(i)?:continue
                    if(thread.optString("id") in gone)changed=true else kept.put(thread)
                }
                copy.put("threads",kept)
            }
        }
        if(delta.has("unreadTotal")&&
            copy.optInt("unreadTotal",-1)!=delta.optInt("unreadTotal",0)){
            copy.put("unreadTotal",delta.optInt("unreadTotal",0));changed=true
        }
        if(changed)inbox=copy
        return changed
    }
    /** True when a mutation response already carried the created
     * thread/message, so no full GET is needed after sending. */
    fun applyMutationResponse(result:JSONObject):Boolean{
        if(result.has("message")||result.has("thread")||
            result.has("threads")||result.has("messages")){
            applyDelta(result);return true
        }
        noteCursor(result)
        return false
    }
    // Real-time differential loop: one initial full load, then long-poll
    // sync with cursor (server holds up to 25 s, returns only new data).
    // Old server without sync: spaced full refresh (45 s), never 12 s.
    LaunchedEffect(loadTick){
        if(auth.sessionToken()==null)return@LaunchedEffect
        var failures=0
        while(isActive){
            try{
                if(inbox==null){
                    refreshInbox();failures=0;continue
                }
                if(syncSupported==false){
                    delay(45_000)
                    refreshInbox();failures=0;continue
                }
                val startedAt=System.currentTimeMillis()
                val delta=auth.supportSync(cursor,25_000)
                if(delta==null){
                    syncSupported=false;continue
                }
                syncSupported=true;failures=0
                val changed=applyDelta(delta)
                // Guard against a server that answers instantly with no
                // changes instead of holding the long-poll.
                if(!changed&&System.currentTimeMillis()-startedAt<2_000)
                    delay(1_000)
            }catch(e:CancellationException){throw e}
            catch(e:NativeCommerceAuth.AuthFailure){
                if(e.code in setOf("SUPPORT_CURSOR_INVALID","CURSOR_INVALID",
                        "CURSOR_EXPIRED","SUPPORT_CURSOR_EXPIRED")){
                    // Stale cursor: one full reload re-anchors the sync.
                    runCatching{refreshInbox()}
                }else{
                    if(inbox==null)loadError=true
                    failures++
                    delay(minOf(30_000L,5_000L*failures))
                }
            }catch(_:Exception){
                if(inbox==null)loadError=true
                failures++
                delay(minOf(30_000L,5_000L*failures))
            }
        }
    }

    val itemsJson=inbox?.optJSONArray("threads")
    val rawThreads=(0 until (itemsJson?.length()?:0))
        .mapNotNull{itemsJson?.optJSONObject(it)}
    fun threadUnread(thread:JSONObject):Int =
        if(thread.optString("id") in locallyRead)0
        else thread.optInt("unread",0)
    // Hilos con no leídos primero, luego por último mensaje.
    val threads=rawThreads.sortedWith(
        compareByDescending<JSONObject>{threadUnread(it)>0}
            .thenByDescending{parseIsoMs(it.optString("last_message_at"))?:0L})
    val unreadTotal=threads.sumOf{threadUnread(it)}
    val active=threads.firstOrNull{it.optString("id")==activeId}
    val entries=active?.optJSONArray("messages")
    val messages=(0 until(entries?.length()?:0)).mapNotNull{entries?.optJSONObject(it)}
    val staffReadAtMs=active?.optString("staffReadAt")
        ?.takeIf{it.isNotBlank()}?.let{parseIsoMs(it)}
    // Aviso anti-spam: el servidor solo emite la suspensión; como heurística
    // local se avisa también si hoy ya hay 3+ hilos con actividad.
    val todayKey=Instant.ofEpochMilli(nowMs).atZone(ZoneId.systemDefault())
        .toLocalDate().toString()
    val threadsToday=threads.count{
        chatDateKey(it.optString("last_message_at"))==todayKey
    }
    val showSpamWarning=suspended || threadsToday>=3

    // Entrada directa (D4, un solo ticket abierto): sin hilos -> chat nuevo
    // limpio; con hilo abierto -> se retoma automáticamente.
    LaunchedEffect(inbox,autoRouted){
        if(autoRouted||inbox==null)return@LaunchedEffect
        autoRouted=true
        val open=threads.firstOrNull{it.optString("status")!="closed"}
        if(open!=null)activeId=open.optString("id")
        else if(threads.isEmpty())newChat=true
    }
    // Al abrir un hilo: marcar leído en el servidor y limpiar el badge local.
    LaunchedEffect(activeId){
        val id=activeId
        if(id.isEmpty()||id in markedRead)return@LaunchedEffect
        markedRead=markedRead+id
        locallyRead=locallyRead+id
        scope.launch{
            runCatching{auth.markSupportThreadRead(id)}
                .onSuccess{applyMutationResponse(it)}
        }
    }

    val displayItems: List<ChatItem> = remember(messages,pending,active,newChat){
        val out=mutableListOf<ChatItem>()
        if((active!=null || newChat) && messages.isEmpty() && pending.isEmpty())
            out += ChatItem.Welcome
        var previous:JSONObject?=null
        messages.forEach{message->
            if(previous==null ||
                chatDateKey(previous!!.optString("at"))!=
                    chatDateKey(message.optString("at")))
                out += ChatItem.Day(message.optString("at"))
            out += ChatItem.Server(message)
            previous=message
        }
        pending.forEach{out += ChatItem.Local(it)}
        out
    }
    val inChat=active!=null || newChat
    LaunchedEffect(activeId,newChat,displayItems.size){
        if(inChat && displayItems.isNotEmpty())
            scroll.animateScrollToItem(displayItems.lastIndex)
    }

    // Servidor antiguo que aún no acepta capturas: error claro y salida
    // de enviar solo texto, en vez de un fallo genérico.
    fun attachmentError(code:String):String? = when(code){
        "SUPPORT_ATTACHMENT_UNSUPPORTED","ATTACHMENT_UNSUPPORTED",
        "UNSUPPORTED_ATTACHMENT","MOBILE_AUTH_BAD_REQUEST"->
            t("El servidor aún no acepta capturas. Quita la imagen y envía solo texto, o inténtalo más tarde.",
                "The server does not accept screenshots yet. Remove the image and send text only, or try again later.")
        "ATTACHMENT_TOO_LARGE","SUPPORT_ATTACHMENT_TOO_LARGE",
        "PAYLOAD_TOO_LARGE"->
            t("La captura es demasiado grande para enviarla.",
                "The screenshot is too large to send.")
        "INVALID_ATTACHMENT","INVALID_ATTACHMENT_URL"->
            t("La captura no es válida. Prueba con otra imagen.",
                "The screenshot is not valid. Try another image.")
        else->null
    }
    fun cannotSend():Boolean = busy||preparingImage||suspended||
        (text.trim().isEmpty()&&selectedImage==null)
    fun sendNow(){
        val trimmed=text.trim()
        val image=selectedImage
        if((trimmed.isEmpty()&&image==null)||busy||preparingImage)return
        if(suspended){
            error=t("Soporte suspendido temporalmente. Podrás escribir de nuevo en %s.",
                "Support is temporarily suspended. You will be able to write again in %s.")
                .format(countdown)
            return
        }
        error=null
        if(newChat){
            // Sin formulario (D3): categoría fija y asunto provisional con los
            // primeros ~60 caracteres; el título real lo pone Yamada.
            busy=true
            scope.launch{
                try{
                    val subject=trimmed.take(60).trim().ifBlank{
                        if(image!=null)t("Captura adjunta","Attached screenshot")
                        else t("Soporte técnico","Technical support")
                    }
                    val result=auth.openSupportThread(subject,category,trimmed,
                        image?.attachment)
                    val id=result.optString("id")
                        .ifBlank{result.optJSONObject("thread")?.optString("id").orEmpty()}
                    text=""
                    selectedImage=null
                    activeId=id
                    newChat=false
                    // New protocol returns the created thread/message: merge
                    // it, no full GET. Old server (id only) falls back once.
                    if(!applyMutationResponse(result))refreshInbox()
                }catch(e:NativeCommerceAuth.AuthFailure){
                    if(e.code=="SUPPORT_SUSPENDED")applySuspension(e.suspendedUntil)
                    else error=(if(image!=null)attachmentError(e.code) else null)
                        ?:t("No se pudo crear la conversación",
                            "Could not create conversation")
                }catch(e:CancellationException){throw e}
                catch(_:Exception){
                    error=t("No se pudo crear la conversación",
                        "Could not create conversation")
                }finally{busy=false}
            }
        }else{
            val key=UUID.randomUUID().toString()
            val item=PendingMsg(key,trimmed,System.currentTimeMillis(),
                image=image?.bitmap,attachment=image?.attachment,
                imageSizeBytes=image?.sizeBytes?:0)
            pending=pending+item
            text=""
            selectedImage=null
            scope.launch{
                try{
                    val result=if(image==null)
                        auth.sendSupportMessage(activeId,trimmed)
                    else auth.sendSupportMessage(activeId,trimmed,image.attachment)
                    if(!applyMutationResponse(result)){
                        // Old server answered without the created message:
                        // text is confirmed locally (replaced by the server
                        // echo on the next sync/refresh); an image needs its
                        // server attachment URL, so only then reload once.
                        if(image==null)applyDelta(JSONObject().put("messages",
                            JSONArray().put(JSONObject()
                                .put("id","local-$key").put("threadId",activeId)
                                .put("sender","user").put("text",trimmed)
                                .put("at",Instant.now().toString()))))
                        else refreshInbox()
                    }
                    pending=pending.filterNot{it.key==key}
                }catch(e:NativeCommerceAuth.AuthFailure){
                    if(e.code=="SUPPORT_SUSPENDED"){
                        pending=pending.filterNot{it.key==key}
                        text=trimmed
                        selectedImage=image
                        applySuspension(e.suspendedUntil)
                    }else{
                        if(image!=null)attachmentError(e.code)?.let{error=it}
                        pending=pending.map{
                            if(it.key==key)it.copy(failed=true) else it
                        }
                    }
                }catch(e:CancellationException){throw e}
                catch(_:Exception){
                    pending=pending.map{
                        if(it.key==key)it.copy(failed=true) else it
                    }
                }
            }
        }
    }
    fun retryPending(item:PendingMsg){
        if(suspended){
            error=t("Soporte suspendido temporalmente. Podrás escribir de nuevo en %s.",
                "Support is temporarily suspended. You will be able to write again in %s.")
                .format(countdown)
            return
        }
        pending=pending.map{if(it.key==item.key)it.copy(failed=false) else it}
        scope.launch{
            try{
                val result=if(item.attachment==null)
                    auth.sendSupportMessage(activeId,item.text)
                else auth.sendSupportMessage(activeId,item.text,item.attachment)
                if(!applyMutationResponse(result)){
                    if(item.attachment==null)applyDelta(JSONObject().put("messages",
                        JSONArray().put(JSONObject()
                            .put("id","local-${item.key}").put("threadId",activeId)
                            .put("sender","user").put("text",item.text)
                            .put("at",Instant.now().toString()))))
                    else refreshInbox()
                }
                pending=pending.filterNot{it.key==item.key}
            }catch(e:NativeCommerceAuth.AuthFailure){
                if(e.code=="SUPPORT_SUSPENDED"){
                    pending=pending.filterNot{it.key==item.key}
                    text=item.text
                    if(item.image!=null&&item.attachment!=null)
                        selectedImage=PreparedImage(item.image,item.attachment,
                            item.imageSizeBytes)
                    applySuspension(e.suspendedUntil)
                }else{
                    if(item.attachment!=null)
                        attachmentError(e.code)?.let{error=it}
                    pending=pending.map{
                        if(it.key==item.key)it.copy(failed=true) else it
                    }
                }
            }catch(e:CancellationException){throw e}
            catch(_:Exception){
                pending=pending.map{
                    if(it.key==item.key)it.copy(failed=true) else it
                }
            }
        }
    }
    fun navigateBack(){
        when{
            active!=null || newChat -> {
                if(newChat && threads.isEmpty()){onExit();return}
                activeId="";newChat=false;text="";error=null;pending=listOf();selectedImage=null;enlargedImage=null
            }
            else->onExit()
        }
    }
    BackHandler(enabled=active!=null||newChat){navigateBack()}

    Column(Modifier.fillMaxSize().background(Color.Black),
        verticalArrangement=Arrangement.spacedBy(8.dp)){
        if(auth.sessionToken()==null){
            Row(Modifier.fillMaxWidth().background(supportPanel)
                .padding(horizontal=8.dp,vertical=8.dp),
                verticalAlignment=Alignment.CenterVertically){
                IconButton(onClick=onExit){
                    Icon(Icons.Outlined.ArrowBack,t("Volver","Back"),tint=supportText)
                }
                Text(t("Centro de asistencia","Support center"),
                    color=supportText,fontSize=18.sp,fontWeight=FontWeight.SemiBold)
            }
            Column(Modifier.fillMaxWidth().padding(24.dp),
                horizontalAlignment=Alignment.CenterHorizontally,
                verticalArrangement=Arrangement.spacedBy(16.dp)){
                Icon(Icons.Outlined.SupportAgent,null,tint=supportText,
                    modifier=Modifier.size(52.dp))
                Text(t("Centro de asistencia","Support center"),
                    color=supportText,fontSize=22.sp,fontWeight=FontWeight.Bold)
                Button(onClick=onSignIn,
                    colors=ButtonDefaults.buttonColors(containerColor=supportText,
                        contentColor=Color.Black)){
                    Text(t("Iniciar sesión","Sign in"))
                }
            }
        }else if(inChat){
            val assignedAgent=conversationAgent(active)
            val agentAvatar=publicAgentText(assignedAgent,"avatar")
            Row(Modifier.fillMaxWidth().background(supportPanel)
                .border(width=.6.dp,color=supportBorder)
                .padding(start=4.dp,end=12.dp,top=10.dp,bottom=10.dp),
                verticalAlignment=Alignment.CenterVertically,
                horizontalArrangement=Arrangement.spacedBy(9.dp)){
                IconButton(onClick={navigateBack()},modifier=Modifier.size(43.dp)){
                    Icon(Icons.Outlined.ArrowBack,
                        t("Conversaciones","Conversations"),tint=supportText)
                }
                CommerceAvatar(agentAvatar,Modifier.size(44.dp))
                Column(Modifier.weight(1f),
                    verticalArrangement=Arrangement.spacedBy(3.dp)){
                    Text(publicAgentText(assignedAgent,"name")?:"Yamada",color=supportText,fontSize=17.sp,
                        fontWeight=FontWeight.Bold,maxLines=1)
                    Text(t("Asistente","Assistant")+" · "+if(active?.optBoolean("agentOnline")==true) t("En línea","Online") else t("Sin conexión","Offline"),
                        color=supportMuted,fontSize=11.sp,maxLines=1)
                }
                if(active!=null)StatusChip(active.optString("status"),language)
            }
            if(showSpamWarning){
                val shape=RoundedCornerShape(16.dp)
                Row(Modifier.fillMaxWidth()
                    .padding(horizontal=12.dp)
                    .background(supportPanel,shape)
                    .border(1.dp,supportAmber,shape)
                    .padding(horizontal=14.dp,vertical=12.dp),
                    verticalAlignment=Alignment.CenterVertically,
                    horizontalArrangement=Arrangement.spacedBy(12.dp)){
                    Icon(Icons.Outlined.WarningAmber,null,tint=supportAmber,
                        modifier=Modifier.size(19.dp))
                    Text(if(suspended)
                        t("Tu acceso a soporte está suspendido temporalmente hasta las %s.",
                            "Your access to support is temporarily suspended until %s.")
                            .format(suspendedUntilText)
                    else t("Has creado varios tickets de soporte hoy. Si sigues creando tickets nuevos, tu acceso a soporte se suspenderá temporalmente (1 hora) y tu cuenta podría correr riesgo de suspensión si continúas.",
                        "You have created several support tickets today. If you keep creating new tickets, your access to support will be suspended temporarily (1 hour) and your account could be at risk of suspension if you continue."),
                        color=supportText,fontSize=12.sp,lineHeight=18.sp)
                }
            }
            LazyColumn(modifier=Modifier.weight(1f).fillMaxWidth(),
                state=scroll,contentPadding=PaddingValues(horizontal=4.dp,vertical=14.dp),
                verticalArrangement=Arrangement.spacedBy(5.dp)){
                itemsIndexed(displayItems,key={index,item->when(item){
                    is ChatItem.Day->"day-${item.at}-$index"
                    is ChatItem.Server->item.row.optString("id").ifBlank{"srv-$index"}
                    is ChatItem.Local->"pending-${item.pending.key}"
                    ChatItem.Welcome->"welcome"
                }}){index,item->
                    when(item){
                        is ChatItem.Day->ChatDayDivider(item.at,language)
                        is ChatItem.Server->{
                            val row=item.row
                            if(row.optString("sender")=="user"){
                                val atMs=parseIsoMs(row.optString("at"))?:Long.MAX_VALUE
                                OwnBubble(row,language,
                                    read=staffReadAtMs!=null && atMs<=staffReadAtMs,
                                    auth=auth,imageCache=imageCache,
                                    onOpenImage={enlargedImage=it})
                            }else{
                                val previous=(displayItems.getOrNull(index-1)
                                    as? ChatItem.Server)?.row
                                val groupStart=previous==null ||
                                    previous.optString("sender")=="user"
                                AgentBubble(row,language,
                                    showAvatar=groupStart,showName=groupStart,
                                    auth=auth,imageCache=imageCache,
                                    onOpenImage={enlargedImage=it})
                            }
                        }
                        is ChatItem.Local->PendingBubble(item.pending,language,
                            onOpenImage={enlargedImage=it}){
                            retryPending(item.pending)
                        }
                        ChatItem.Welcome->WelcomeBubble(language)
                    }
                }
            }
            if(active?.optString("status")=="closed"){
                val shape=RoundedCornerShape(16.dp)
                Row(Modifier.fillMaxWidth()
                    .padding(horizontal=12.dp,vertical=12.dp)
                    .background(supportPanel,shape)
                    .border(1.dp,supportBorder,shape)
                    .padding(horizontal=14.dp,vertical=12.dp),
                    verticalAlignment=Alignment.CenterVertically,
                    horizontalArrangement=Arrangement.spacedBy(12.dp)){
                    Icon(Icons.Outlined.Lock,null,tint=supportText,
                        modifier=Modifier.size(19.dp))
                    Column(verticalArrangement=Arrangement.spacedBy(3.dp)){
                        Text(t("Conversación cerrada","Conversation closed"),
                            color=supportText,fontSize=13.sp,fontWeight=FontWeight.SemiBold)
                        Text(t("Puedes consultar los mensajes anteriores.",
                            "You can still read earlier messages."),
                            color=supportMuted,fontSize=11.sp)
                    }
                }
            }else{
                Column(Modifier.fillMaxWidth().padding(horizontal=12.dp,vertical=8.dp),
                    verticalArrangement=Arrangement.spacedBy(6.dp)){
                    if(preparingImage){
                        Row(Modifier.fillMaxWidth()
                            .background(supportPanel,RoundedCornerShape(18.dp))
                            .border(1.dp,supportBorder,RoundedCornerShape(18.dp))
                            .padding(horizontal=14.dp,vertical=12.dp),
                            verticalAlignment=Alignment.CenterVertically,
                            horizontalArrangement=Arrangement.spacedBy(10.dp)){
                            CircularProgressIndicator(color=supportText,
                                strokeWidth=2.dp,modifier=Modifier.size(18.dp))
                            Text(t("Preparando captura…","Preparing screenshot…"),
                                color=supportMuted,fontSize=12.sp)
                        }
                    }else selectedImage?.let{image->
                        Row(Modifier.fillMaxWidth()
                            .background(supportPanel,RoundedCornerShape(18.dp))
                            .border(1.dp,supportBorder,RoundedCornerShape(18.dp))
                            .padding(8.dp),
                            verticalAlignment=Alignment.CenterVertically,
                            horizontalArrangement=Arrangement.spacedBy(10.dp)){
                            Image(image.bitmap.asImageBitmap(),
                                contentDescription=t("Captura adjunta",
                                    "Attached screenshot"),
                                modifier=Modifier.size(64.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable{enlargedImage=image.bitmap},
                                contentScale=ContentScale.Crop)
                            Column(Modifier.weight(1f),
                                verticalArrangement=Arrangement.spacedBy(3.dp)){
                                Text(t("Captura lista para enviar",
                                    "Screenshot ready to send"),
                                    color=supportText,fontSize=13.sp,
                                    fontWeight=FontWeight.SemiBold)
                                Text("${image.bitmap.width} × ${image.bitmap.height} · "+
                                    "${max(1,image.sizeBytes/1024)} KB",
                                    color=supportMuted,fontSize=11.sp)
                            }
                            IconButton(onClick={selectedImage=null},
                                enabled=!busy){
                                Icon(Icons.Outlined.Close,
                                    t("Quitar captura","Remove screenshot"),
                                    tint=supportText)
                            }
                        }
                    }
                    Row(Modifier.fillMaxWidth()
                        .background(supportPanel,RoundedCornerShape(28.dp))
                        .border(1.dp,supportBorder,RoundedCornerShape(28.dp))
                        .padding(start=6.dp,end=6.dp,top=5.dp,bottom=5.dp),
                        verticalAlignment=Alignment.Bottom,
                        horizontalArrangement=Arrangement.spacedBy(8.dp)){
                        IconButton(onClick={
                                imagePicker.launch(PickVisualMediaRequest(
                                    ActivityResultContracts.PickVisualMedia.ImageOnly))
                            },
                            enabled=!busy&&!suspended&&!preparingImage,
                            modifier=Modifier.size(40.dp)){
                            Icon(Icons.Outlined.Image,
                                t("Adjuntar captura","Attach screenshot"),
                                tint=if(busy||suspended||preparingImage)
                                    supportMuted else supportText,
                                modifier=Modifier.size(20.dp))
                        }
                        BasicTextField(value=text,
                            onValueChange={text=it.take(4000)},
                            modifier=Modifier.weight(1f),enabled=!busy&&!suspended,
                            maxLines=4,cursorBrush=SolidColor(supportText),
                            textStyle=TextStyle(color=supportText,fontSize=14.sp,
                                lineHeight=20.sp),
                            decorationBox={inner->
                                Box(Modifier.padding(vertical=12.dp)){
                                    if(text.isBlank())Text(
                                        t("Escribe un mensaje","Write a message"),
                                        color=supportMuted,fontSize=14.sp)
                                    inner()
                                }
                            })
                        IconButton(onClick={sendNow()},
                            enabled=!cannotSend(),
                            modifier=Modifier.size(40.dp)
                                .background(if(cannotSend())Color(0xFF444444)
                                    else supportText,CircleShape)){
                            if(busy)CircularProgressIndicator(
                                color=Color.Black,strokeWidth=2.dp,
                                modifier=Modifier.size(18.dp))
                            else Icon(Icons.Outlined.Send,t("Enviar","Send"),
                                tint=if(cannotSend())supportMuted else Color.Black,
                                modifier=Modifier.size(19.dp))
                        }
                    }
                    Row(Modifier.fillMaxWidth(),
                        horizontalArrangement=Arrangement.SpaceBetween){
                        Text(t("Puedes adjuntar una captura",
                            "You can attach a screenshot"),
                            color=supportMuted,fontSize=10.sp)
                        if(text.length>3500)
                            Text("${text.length} / 4.000",color=supportMuted,
                                fontSize=10.sp)
                    }
                    if(suspended){
                        Text(t("Soporte suspendido temporalmente. Podrás escribir de nuevo en %s.",
                            "Support is temporarily suspended. You will be able to write again in %s.")
                            .format(countdown),
                            color=supportAmber,fontSize=12.sp)
                    }
                }
            }
        }else{
            Row(Modifier.fillMaxWidth().background(supportPanel)
                .padding(horizontal=5.dp,vertical=9.dp),
                verticalAlignment=Alignment.CenterVertically,
                horizontalArrangement=Arrangement.spacedBy(7.dp)){
                IconButton(onClick=onExit,modifier=Modifier.size(42.dp)){
                    Icon(Icons.Outlined.ArrowBack,t("Volver","Back"),tint=supportText)
                }
                Column(Modifier.weight(1f)){
                    Row(verticalAlignment=Alignment.CenterVertically,
                        horizontalArrangement=Arrangement.spacedBy(8.dp)){
                        Text(t("Mensajes","Messages"),color=supportText,
                            fontSize=20.sp,fontWeight=FontWeight.Bold)
                        UnreadPill(unreadTotal)
                    }
                    Text(t("Asistencia privada de SP-DECODE",
                        "Private SP-DECODE support"),color=supportMuted,
                        fontSize=11.sp,maxLines=1)
                }
                Button(onClick={newChat=true;text="";error=null;selectedImage=null},
                    contentPadding=PaddingValues(horizontal=12.dp,vertical=8.dp),
                    colors=ButtonDefaults.buttonColors(containerColor=supportText,
                        contentColor=Color.Black)){
                    Icon(Icons.Outlined.Add,null,modifier=Modifier.size(17.dp))
                    Spacer(Modifier.width(3.dp))
                    Text(t("Nuevo","New"),fontSize=11.sp)
                }
            }
            if(inbox==null && !loadError){
                // Estado de carga real: skeleton de 3 filas, nunca el falso vacío.
                Column(Modifier.fillMaxWidth().padding(horizontal=12.dp,vertical=6.dp),
                    verticalArrangement=Arrangement.spacedBy(9.dp)){
                    repeat(3){
                        Row(Modifier.fillMaxWidth()
                            .background(supportPanel,RoundedCornerShape(20.dp))
                            .padding(horizontal=13.dp,vertical=15.dp),
                            verticalAlignment=Alignment.CenterVertically,
                            horizontalArrangement=Arrangement.spacedBy(13.dp)){
                            Box(Modifier.size(44.dp)
                                .background(supportElevated,CircleShape))
                            Column(Modifier.weight(1f),
                                verticalArrangement=Arrangement.spacedBy(8.dp)){
                                Box(Modifier.fillMaxWidth(0.6f).height(14.dp)
                                    .background(supportElevated,RoundedCornerShape(4.dp)))
                                Box(Modifier.fillMaxWidth(0.85f).height(12.dp)
                                    .background(supportElevated,RoundedCornerShape(4.dp)))
                            }
                        }
                    }
                }
            }else if(inbox==null && loadError){
                Column(Modifier.fillMaxWidth().padding(24.dp),
                    horizontalAlignment=Alignment.CenterHorizontally,
                    verticalArrangement=Arrangement.spacedBy(16.dp)){
                    Text(t("No se pudieron cargar las conversaciones",
                        "Could not load conversations"),
                        color=supportError,fontSize=13.sp)
                    Button(onClick={loadTick++},
                        colors=ButtonDefaults.buttonColors(
                            containerColor=supportText,contentColor=Color.Black)){
                        Text(t("Reintentar","Retry"))
                    }
                }
            }else{
                Column(Modifier.fillMaxWidth().padding(horizontal=12.dp),
                    verticalArrangement=Arrangement.spacedBy(9.dp)){
                    Row(Modifier.fillMaxWidth()
                        .background(supportPanel,RoundedCornerShape(20.dp))
                        .border(1.dp,supportBorder,RoundedCornerShape(20.dp))
                        .padding(horizontal=13.dp,vertical=4.dp),
                        verticalAlignment=Alignment.CenterVertically,
                        horizontalArrangement=Arrangement.spacedBy(8.dp)){
                        Icon(Icons.Outlined.Search,null,tint=supportMuted,
                            modifier=Modifier.size(19.dp))
                        BasicTextField(value=search,
                            onValueChange={search=it},
                            modifier=Modifier.weight(1f),singleLine=true,
                            cursorBrush=SolidColor(supportText),
                            textStyle=TextStyle(color=supportText,fontSize=14.sp),
                            decorationBox={inner->
                                Box(Modifier.padding(vertical=11.dp)){
                                    if(search.isBlank())Text(
                                        t("Buscar conversaciones","Search conversations"),
                                        color=supportMuted,fontSize=14.sp)
                                    inner()
                                }
                            })
                    }
                    Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement=Arrangement.spacedBy(8.dp)){
                        listOf("all" to t("Todos","All"),
                            "open" to t("Abiertos","Open"),
                            "answered" to t("Respondido","Answered"),
                            "closed" to t("Cerrado","Closed")).forEach{(id,label)->
                            val selected=filter==id
                            Box(Modifier
                                .background(if(selected)supportText else supportPanel,
                                    RoundedCornerShape(50))
                                .border(.8.dp,supportBorder,RoundedCornerShape(50))
                                .clickable{filter=id}
                                .padding(horizontal=13.dp,vertical=8.dp),
                                contentAlignment=Alignment.Center){
                                Text(label,
                                    color=if(selected)Color.Black else supportText,
                                    fontSize=12.sp,fontWeight=FontWeight.SemiBold)
                            }
                        }
                    }
                }
                val visible=threads.filter{thread->
                    val statusOk=when(filter){
                        "open"->thread.optString("status")!="closed"
                        "answered"->thread.optString("status")=="answered"
                        "closed"->thread.optString("status")=="closed"
                        else->true
                    }
                    if(!statusOk)return@filter false
                    if(search.isBlank())return@filter true
                    val query=search.trim().lowercase()
                    val all=thread.optJSONArray("messages")
                    val last=all?.optJSONObject((all.length()-1).coerceAtLeast(0))
                    thread.optString("subject").lowercase().contains(query) ||
                        last?.optString("text").orEmpty().lowercase().contains(query)
                }
                if(visible.isEmpty()){
                    Column(Modifier.fillMaxWidth().padding(24.dp),
                        horizontalAlignment=Alignment.CenterHorizontally,
                        verticalArrangement=Arrangement.spacedBy(16.dp)){
                        Text(if(search.isNotBlank()||filter!="all")
                            t("No hay conversaciones con ese filtro.",
                                "No conversations match that filter.")
                        else t("Todavía no tienes conversaciones.",
                            "You have no conversations yet."),
                            color=supportMuted,fontSize=13.sp)
                        if(search.isBlank()&&filter=="all"){
                            Button(onClick={newChat=true;text="";error=null;selectedImage=null},
                                colors=ButtonDefaults.buttonColors(
                                    containerColor=supportText,
                                    contentColor=Color.Black)){
                                Text(t("Escribir a soporte","Write to support"))
                            }
                        }
                    }
                }else{
                    LazyColumn(modifier=Modifier.weight(1f)
                            .padding(horizontal=16.dp,vertical=10.dp)){
                        itemsIndexed(visible,key={_,it->it.optString("id")}){index,thread->
                            val unread=threadUnread(thread)
                            val all=thread.optJSONArray("messages")
                            val last=all?.optJSONObject((all.length()-1).coerceAtLeast(0))
                            val lastFromAgent=last?.optString("sender")=="admin"
                            val assignedAgent=conversationAgent(thread)
                            val rowAvatar=publicAgentText(assignedAgent,"avatar")
                            val agentName=publicAgentText(assignedAgent,"name")?:"Yamada"
                            val status=thread.optString("status")
                            val statusText=when(status){
                                "answered"->t("Respondido","Answered")
                                "closed"->t("Cerrado","Closed")
                                else->t("Pendiente","Pending")
                            }
                            val statusColor=when(status){
                                "answered"->supportGreen
                                "closed"->supportMuted
                                else->supportAmber
                            }
                            val lastText=last?.optString("text").orEmpty()
                                .ifBlank{
                                    if(last?.let{attachmentMeta(it)}!=null)
                                        t("Captura adjunta","Attached screenshot")
                                    else ""
                                }
                            val shape=RoundedCornerShape(
                                topStart=if(index==0)22.dp else 0.dp,
                                topEnd=if(index==0)22.dp else 0.dp,
                                bottomStart=if(index==visible.lastIndex)22.dp else 0.dp,
                                bottomEnd=if(index==visible.lastIndex)22.dp else 0.dp)
                            Column(Modifier.fillMaxWidth().clip(shape).background(supportInboxPanel)){
                                Row(Modifier.fillMaxWidth().clickable{
                                    activeId=thread.optString("id")
                                    newChat=false;text="";error=null;selectedImage=null
                                }.padding(horizontal=14.dp,vertical=16.dp),
                                    verticalAlignment=Alignment.Top,
                                    horizontalArrangement=Arrangement.spacedBy(12.dp)){
                                    Box{
                                        CommerceAvatar(rowAvatar,Modifier.size(52.dp))
                                        if(thread.optBoolean("agentOnline"))Box(
                                            Modifier.align(Alignment.BottomEnd).size(12.dp)
                                                .background(supportGreen,CircleShape)
                                                .border(2.dp,supportInboxPanel,CircleShape))
                                    }
                                    Column(Modifier.weight(1f),verticalArrangement=Arrangement.spacedBy(6.dp)){
                                        Text(thread.optString("subject"),color=supportText,
                                            fontSize=15.sp,fontWeight=if(unread>0)FontWeight.Bold else FontWeight.SemiBold,
                                            maxLines=2,overflow=TextOverflow.Ellipsis)
                                        Text((if(lastFromAgent)
                                            publicAgentText(last?.optJSONObject("agent"),"name")?:agentName
                                            else t("Tú","You"))+": "+lastText,
                                            color=if(unread>0)supportText else supportMuted,
                                            fontSize=13.sp,maxLines=1,overflow=TextOverflow.Ellipsis)
                                        Row(verticalAlignment=Alignment.CenterVertically,
                                            horizontalArrangement=Arrangement.spacedBy(6.dp)){
                                            Box(Modifier.size(5.dp).background(statusColor,CircleShape))
                                            Text(agentName+" · "+statusText,color=statusColor,fontSize=11.sp,
                                                maxLines=1,overflow=TextOverflow.Ellipsis)
                                        }
                                    }
                                    Column(horizontalAlignment=Alignment.End,
                                        verticalArrangement=Arrangement.spacedBy(13.dp)){
                                        Text(conversationTime(thread.optString("last_message_at"),language),
                                            color=if(unread>0)supportText else supportMuted,fontSize=10.sp,
                                            maxLines=1)
                                        UnreadPill(unread)
                                    }
                                }
                                if(index<visible.lastIndex)HorizontalDivider(
                                    modifier=Modifier.padding(start=78.dp,end=14.dp),
                                    color=supportBorder.copy(alpha=.35f),thickness=.5.dp)
                            }
                        }
                    }
                }
            }
        }
        if(busy)LinearProgressIndicator(Modifier.fillMaxWidth(),color=supportText)
        if(error!=null)Text(error.orEmpty(),color=supportError,fontSize=12.sp,
            modifier=Modifier.padding(horizontal=16.dp))
        enlargedImage?.let{image->
            SupportImageViewer(image,language){enlargedImage=null}
        }
    }
}
