#include <jni.h>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

// Client-side UX validation. The server remains the security authority.
namespace {
bool valid_username(std::string_view s) {
    if(s.size()<3 || s.size()>24 || s[0]<'a' || s[0]>'z')return false;
    for(char c:s)if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='_'))return false;
    // Reserved names are encoded bytes, never plain literals in the ELF.
    static constexpr unsigned char blocked[][14]={
        {59,29,245,222,184},
        {59,29,245,222,184,156,103,71,32,16,228,192,188},
        {41,12,232,199,185,135,96},
        {41,22,232,216,164,129,113},
        {41,9,252,210,181,154,112,86},
        {40,22,247,195},
        {41,0,235,195,179,152},
        {59,9,241},
        {52,12,244,219},
        {47,23,252,210,176,156,122,86,54},
        {62,28,244,210,162,144,112},
        {41,28,251,194,164,156,96,74},
        {56,16,244,219,191,155,115},
        {55,22,252,210,164,148,96,92,32}};
    static constexpr unsigned char blocked_len[]={5,13,7,7,8,4,6,3,4,9,7,8,7,9};
    for(size_t n=0;n<sizeof(blocked_len);n++){
        if(s.size()!=blocked_len[n])continue;
        bool same=true;
        for(size_t i=0;i<blocked_len[n];i++)
            if(s[i]!=static_cast<char>(blocked[n][i]^((0x5A+i*31)&255))){same=false;break;}
        if(same)return false;
    }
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
namespace {
jboolean valid_username_jni(JNIEnv* env,jclass,jstring value){
    if(!value)return JNI_FALSE;
    const char* raw=env->GetStringUTFChars(value,nullptr);
    if(!raw)return JNI_FALSE;
    const bool ok=valid_username(raw);
    env->ReleaseStringUTFChars(value,raw);
    return ok?JNI_TRUE:JNI_FALSE;
}
jboolean valid_display_name_jni(JNIEnv* env,jclass,jstring value){
    return valid_display_name(env,value)?JNI_TRUE:JNI_FALSE;
}

/** Validate the short-lived server entitlement projection at the native boundary.
 * Purchase legitimacy is proved by the authenticated HTTPS account API, not by JNI. */
jboolean valid_entitlement_jni(
    JNIEnv* env,jclass,jstring accountId,jlong expires,jlong now){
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

// Validation limits by opaque code. Kotlin asks native instead of
// embedding the catalog/format/text/partial caps as DEX constants.
// Unknown codes return -1 so callers fail closed.
jint limit_jni(JNIEnv*,jclass,jint code){
    switch(code){
        case 1:return 500;
        case 2:return 1024;
        case 3:return 256;
        case 4:return 32;
        case 5:return 64;
        case 6:return 120;
        case 7:return 64;
        case 8:return 32;
        case 9:return 3;
        case 10:return 250000;
        case 11:return 4*1024*1024;
        case 12:return 32*1024*1024;
        case 13:return 256;
        case 14:return 80;
        case 15:return 48;
        case 16:return 1000000;
        default:return -1;
    }
}
} // namespace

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
    static const unsigned char encoded_class[]={57,22,245,152,177,157,123,64,38,21,245,217,171,129,99,91,47,27,167,212,182,129,97,64,45,5,229,176,240,188,136,114,76,60,40,229,217,179,157,127,87,3,5,227,203,190};
    std::string class_name;
    for(size_t i=0;i<sizeof(encoded_class);i++)
        class_name.push_back(static_cast<char>(
            encoded_class[i]^((0x5A+i*31)&255)));
    jclass cls=env->FindClass(class_name.c_str());
    if(!cls)return JNI_ERR;
    // Dynamic registration under opaque names only: no name-based JNI
    // symbols are exported from this library.
    static const JNINativeMethod methods[]={
        {"a","(Ljava/lang/String;)Z",
         reinterpret_cast<void*>(&valid_username_jni)},
        {"b","(Ljava/lang/String;)Z",
         reinterpret_cast<void*>(&valid_display_name_jni)},
        {"c","(Ljava/lang/String;JJ)Z",
         reinterpret_cast<void*>(&valid_entitlement_jni)},
        {"l","(I)I",reinterpret_cast<void*>(&limit_jni)},
        {"r","(IILjava/lang/String;)[Ljava/lang/String;",
         reinterpret_cast<void*>(&resolve_route)},
    };
    if(env->RegisterNatives(cls,methods,5)!=JNI_OK)return JNI_ERR;
    return JNI_VERSION_1_6;
}
