package com.ghostdeveloper.spdecode

import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

/** Familiar "no ads" symbol: dark-red prohibition circle (Block) with the
 * white ADS label centred inside the circle, on the AMOLED storefront. */
@Composable
internal fun AdFreeSymbol(modifier:Modifier=Modifier){
    BoxWithConstraints(modifier,contentAlignment=Alignment.Center){
        Icon(Icons.Outlined.Block,contentDescription=null,
            tint=Color(0xFFB71C1C),
            modifier=Modifier.fillMaxSize())
        val labelSize=(minOf(maxWidth,maxHeight).value*0.24f).coerceIn(6f,20f)
        Text("ADS",
            color=Color(0xFFFFFFFF),
            fontSize=labelSize.sp,
            lineHeight=labelSize.sp,
            fontWeight=FontWeight.Black,
            maxLines=1)
    }
}
