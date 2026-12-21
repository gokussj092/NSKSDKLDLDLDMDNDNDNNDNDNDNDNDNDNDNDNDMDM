#include <jni.h>
#include <cstddef>
#include <cstdint>
#include <string_view>

// Client-side UX validation. The server remains the security authority.
namespace {
bool valid_username(std::string_view s) {
    if(s.size()<3 || s.size()>24 || s[0]<'a' || s[0]>'z')return false;
    for(char c:s)if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='_'))return false;
    constexpr std::string_view blocked[]={"admin","administrator","support","soporte",
        "spdecode","root","system","api","null","undefined","deleted","security",
        "billing","moderator"};
    for(auto forbidden:blocked)if(s==forbidden)return false;
    return true;
}
bool valid_display_name(JNIEnv* env,jstring value) {
    if(!value)return false;
    const jsize size=env->GetStringLength(value);
    if(size<1 || size>160)return false;
    const jchar* chars=env->GetStringChars(value,nullptr);
    if(!chars)return false;
    size_t codepoints=0;
    bool valid=true;
    for(jsize i=0;i<size;i++){
        uint32_t cp=chars[i];
        if(cp>=0xD800&&cp<=0xDBFF){
            if(i+1>=size || chars[i+1]<0xDC00 || chars[i+1]>0xDFFF){valid=false;break;}
            cp=0x10000+((cp-0xD800)<<10)+(chars[++i]-0xDC00);
        }else if(cp>=0xDC00&&cp<=0xDFFF){valid=false;break;}
        if(cp<0x20 || (cp>=0x7F&&cp<=0x9F) ||
           (cp>=0x202A&&cp<=0x202E) || (cp>=0x2066&&cp<=0x2069)){
            valid=false;break;
        }
        if(++codepoints>80){valid=false;break;}
    }
    env->ReleaseStringChars(value,chars);
    return valid && codepoints>=1;
}
}
extern "C" JNIEXPORT jboolean JNICALL
Java_com_ghostdeveloper_spdecode_NativeProfileRules_validUsername(
    JNIEnv* env,jobject,jstring value){
    if(!value)return JNI_FALSE;
    const char* raw=env->GetStringUTFChars(value,nullptr);
    if(!raw)return JNI_FALSE;
    const bool ok=valid_username(raw);
    env->ReleaseStringUTFChars(value,raw);
    return ok?JNI_TRUE:JNI_FALSE;
}
extern "C" JNIEXPORT jboolean JNICALL
Java_com_ghostdeveloper_spdecode_NativeProfileRules_validDisplayName(
    JNIEnv* env,jobject,jstring value){
    return valid_display_name(env,value)?JNI_TRUE:JNI_FALSE;
}

/** Validate the short-lived server entitlement projection at the native boundary.
 * Purchase legitimacy is proved by the authenticated HTTPS account API, not by JNI. */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_ghostdeveloper_spdecode_NativeAdsGate_validServerEntitlement(
    JNIEnv* env,jobject,jstring accountId,jlong expires,jlong now){
    if(!accountId||now<=0||expires<=now||
       expires-now>3650LL*86400000LL)return JNI_FALSE;
    const char* bytes=env->GetStringUTFChars(accountId,nullptr);
    if(!bytes)return JNI_FALSE;
    const std::string_view id(bytes);
    bool valid=id.size()>=16 && id.size()<=80;
    for(char c:id)if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||
        (c>='0'&&c<='9')||c=='-'||c=='_'))valid=false;
    env->ReleaseStringUTFChars(accountId,bytes);
    return valid?JNI_TRUE:JNI_FALSE;
}

// Commercial route resolver: Kotlin passes only opaque operation codes.
// Host, paths and header names/values are per-build encoded (see
// commerce_routes.h.in) and never appear as clear text in the DEX.
// Registered dynamically in JNI_OnLoad under an opaque name.
#include "commerce_routes.h"
#include <string>
#include <vector>
namespace {
bool valid_job_id(const std::string& s){
    if(s.empty()||s.size()>80)return false;
    for(char c:s)if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||
        (c>='0'&&c<='9')||c=='-'||c=='_'))return false;
    return true;
}
bool valid_relative(const std::string& s,bool api_only){
    if(s.empty()||s.size()>512)return false;
    if(api_only){ if(s.rfind(commerce::apiPrefix(),0)!=0)return false; }
    else if(s[0]!='/'||(s.size()>1&&s[1]=='/'))return false;
    if(s.find("..")!=std::string::npos||s.find("://")!=std::string::npos||
       s.find('\\')!=std::string::npos)return false;
    for(unsigned char c:s)if(c<=0x20||c==0x7f)return false;
    return true;
}
jobjectArray resolve_route(JNIEnv* env,jclass,jint op,jint method,jstring arg){
    std::string suffix;
    if(arg){const char* raw=env->GetStringUTFChars(arg,nullptr);
        if(!raw)return nullptr; suffix=raw; env->ReleaseStringUTFChars(arg,raw);}
    const std::string origin=commerce::origin();
    std::string url;
    if(op>=1&&op<=19){
        if(!suffix.empty())return nullptr;
        url=origin+commerce::route(op);
    }else if(op==20){
        if(!valid_job_id(suffix))return nullptr;
        url=origin+commerce::analysisPrefix()+suffix+commerce::analysisSuffix();
    }else if(op==21){
        if(!valid_relative(suffix,true))return nullptr;
        url=origin+suffix;
    }else if(op==22){
        if(!valid_relative(suffix,false))return nullptr;
        url=origin+suffix;
    }else return nullptr;
    std::string extra_name,extra_value;
    if(op==11&&method==0){extra_name=commerce::hSupportAvatars();extra_value=commerce::vShared();}
    if(op==2&&method==1){extra_name=commerce::hMobileAuth();extra_value=commerce::vAndroid();}
    const long read_timeout=(op==11&&method==1)?30000:8000;
    const long body_limit=(op==11&&method==1)?2300000:(op==5?119000:16384);
    const long response_limit=(op==11&&method==0)?4L*1024*1024:256L*1024;
    std::vector<std::string> out={url,origin,commerce::hAccept(),commerce::vJson(),
        commerce::hCache(),commerce::vNoStore(),commerce::hAuth(),commerce::hBearer(),
        commerce::hOrigin(),commerce::hContentType(),commerce::vJson(),
        extra_name,extra_value,std::to_string(read_timeout),
        std::to_string(body_limit),std::to_string(response_limit),"",
        commerce::hSetAuthToken()};
    jclass cls=env->FindClass("java/lang/String");
    if(!cls)return nullptr;
    jobjectArray arr=env->NewObjectArray((jsize)out.size(),cls,nullptr);
    if(!arr)return nullptr;
    for(size_t i=0;i<out.size();++i){
        jstring s=env->NewStringUTF(out[i].c_str());
        if(!s)return nullptr;
        env->SetObjectArrayElement(arr,(jsize)i,s);
        env->DeleteLocalRef(s);
    }
    return arr;
}
}
extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm,void*){
    JNIEnv* env=nullptr;
    if(vm->GetEnv(reinterpret_cast<void**>(&env),JNI_VERSION_1_6)!=JNI_OK||!env)
        return JNI_ERR;
    jclass cls=env->FindClass("com/ghostdeveloper/spdecode/NativeProfileRules");
    if(!cls)return JNI_ERR;
    static const JNINativeMethod methods[]={
        {"r","(IILjava/lang/String;)[Ljava/lang/String;",
         reinterpret_cast<void*>(&resolve_route)},
    };
    if(env->RegisterNatives(cls,methods,1)!=JNI_OK)return JNI_ERR;
    return JNI_VERSION_1_6;
}
