package com.ghostdeveloper.spdecode

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.TextStyle
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import androidx.compose.ui.unit.dp
import com.ghostdeveloper.spdecode.parity.HcHccfgPort

/**
 * Only used when HCCFG explicitly declares a password and/or HWID lock.
 * Secure dialog; no key harvesting, device-id autofill or backend interaction.
 * Password input is consumed once and cleared before dismissing the dialog.
 */
@Composable
internal fun HcProtectedImportDialog(
    filename:String,
    requirements:HcHccfgPort.Requirements,
    onSubmit:(password:String?,hwid:String?)->Unit,
    onCancel:()->Unit,
    // OneSSH HWIDs are grouped alphanumerics (e.g. XXXX-XXXX-XXXX-XXXX),
    // not the 32-hex HTTP Custom shape; callers may widen the pattern.
    hwidPattern:Regex=Regex("[0-9a-fA-FhH]{32}"),
    hwidMaxLength:Int=32,
    // App that owns the lock. OneSSH/Hex Custom/Tunneltweak reuse this
    // dialog; they must not be labelled HTTP Custom.
    appName:String="HTTP Custom",
) {
    val isHttpCustom=appName=="HTTP Custom"
    var password by remember(filename) { mutableStateOf("") }
    var hwid by remember(filename) { mutableStateOf("") }
    val hwidValid=hwid.trim().matches(hwidPattern)
    val ready=(!requirements.passwordRequired || password.isNotEmpty()) &&
        (!requirements.hwidRequired || hwidValid)
    fun dismiss(){
        password=""
        hwid=""
        onCancel()
    }
    AlertDialog(
        onDismissRequest={dismiss()},
        properties=DialogProperties(securePolicy=SecureFlagPolicy.SecureOn),
        icon={Icon(Icons.Outlined.Lock,null,tint=Color(0xFFF7F7F7))},
        title={Text(if(isHttpCustom)stringResource(R.string.hc_auth_title)
            else appName,
            color=Color(0xFFF7F7F7),fontWeight=FontWeight.SemiBold)},
        text={
            Column(
                Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement=Arrangement.spacedBy(12.dp),
            ){
                Text(stringResource(R.string.hc_auth_description,filename),
                    color=Color(0xFFABABAB))
                if(requirements.passwordRequired) {
                    OutlinedTextField(
                        value=password,
                        onValueChange={ if(it.toByteArray(Charsets.UTF_8).size<=4096)password=it },
                        singleLine=true,
                        shape=RoundedCornerShape(13.dp),
                        modifier=Modifier.fillMaxWidth(),
                        textStyle=TextStyle(color=Color(0xFFF7F7F7)),
                        label={Text(stringResource(R.string.hc_auth_password))},
                        visualTransformation=PasswordVisualTransformation(),
                        keyboardOptions=KeyboardOptions(
                            capitalization=KeyboardCapitalization.None,
                            autoCorrectEnabled=false),
                    )
                }
                if(requirements.hwidRequired) {
                    OutlinedTextField(
                        value=hwid,
                        onValueChange={if(it.length<=hwidMaxLength)hwid=it},
                        singleLine=true,
                        modifier=Modifier.fillMaxWidth(),
                        textStyle=TextStyle(color=Color(0xFFF7F7F7)),
                        label={Text(if(isHttpCustom)
                            stringResource(R.string.hc_auth_hwid) else "HWID")},
                        supportingText=if(isHttpCustom)({Text(
                            stringResource(R.string.hc_auth_hwid_hint))}) else null,
                        keyboardOptions=KeyboardOptions(
                            capitalization=KeyboardCapitalization.None,
                            autoCorrectEnabled=false),
                    )
                }
                Text(stringResource(R.string.hc_auth_privacy),
                    style=MaterialTheme.typography.bodySmall,color=Color(0xFFABABAB))
            }
        },
        confirmButton={
            TextButton(enabled=ready,onClick={
                if(ready) {
                    val pw=if(requirements.passwordRequired)password else null
                    val hw=if(requirements.hwidRequired)hwid else null
                    password="";hwid=""
                    onSubmit(pw,hw)
                }
            }){Text(stringResource(R.string.hc_auth_unlock),color=Color(0xFFF7F7F7))}
        },
        dismissButton={
            TextButton(onClick={dismiss()}){Text(stringResource(R.string.cancel),
                color=Color(0xFFABABAB))}
        },
        containerColor=Color.Black,
        tonalElevation=0.dp,
        titleContentColor=Color(0xFFF7F7F7),
        textContentColor=Color(0xFFABABAB),
        shape=RoundedCornerShape(17.dp),
    )
}
