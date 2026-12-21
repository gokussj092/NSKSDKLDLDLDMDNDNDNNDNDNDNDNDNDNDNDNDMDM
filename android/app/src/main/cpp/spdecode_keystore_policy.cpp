#include "spdecode_keystore_policy.h"
#include <algorithm>
#include <cctype>
#include <limits>

namespace spdecode {
namespace {
constexpr const char* kOld="spdecode.transport.v2";
constexpr const char* kPrefix="spdecode.transport.v3.";
bool urlChar(unsigned char c) {
    return (c>='A'&&c<='Z')||(c>='a'&&c<='z')||
           (c>='0'&&c<='9')||c=='-'||c=='_';
}
// Creation millis embedded in a v3 alias; 0 for the legacy alias and for
// malformed v3 aliases, which therefore sort as the oldest.
std::int64_t keystoreAliasCreatedMillis(const std::string& alias) {
    if(alias.compare(0,std::char_traits<char>::length(kPrefix),kPrefix)!=0)
        return 0;
    const auto start=std::char_traits<char>::length(kPrefix);
    const auto dot=alias.find('.',start);
    const auto end=dot==std::string::npos?alias.size():dot;
    if(end==start)return 0;
    std::int64_t created=0;
    for(std::size_t i=start;i<end;++i){
        const unsigned char c=static_cast<unsigned char>(alias[i]);
        if(c<'0'||c>'9'||created>(std::numeric_limits<std::int64_t>::max()-9)/10)
            return 0;
        created=created*10+(c-'0');
    }
    return created;
}
} // namespace
bool managedKeystoreAlias(const std::string& alias) {
    return alias==kOld || (alias.size()>std::char_traits<char>::length(kPrefix) &&
        alias.compare(0,std::char_traits<char>::length(kPrefix),kPrefix)==0);
}
std::vector<std::string> managedKeystoreAliases(const std::vector<std::string>& all){
    std::vector<std::string> result;
    for(const auto& alias:all)if(managedKeystoreAlias(alias))result.push_back(alias);
    return result;
}
std::string preferredKeystoreAlias(const std::vector<std::string>& aliases) {
    std::string newest;
    for(const auto& alias:aliases){
        if(alias.compare(0,std::char_traits<char>::length(kPrefix),kPrefix)==0 &&
           alias>newest)newest=alias;
    }
    if(!newest.empty())return newest;
    return std::find(aliases.begin(),aliases.end(),kOld)!=aliases.end()?kOld:"";
}
bool shouldPurgeKeystoreAlias(const std::string& alias,const std::string& active,
                             std::int64_t now) {
    if(alias==active || now<=0 || alias.compare(0,std::char_traits<char>::length(kPrefix),kPrefix)!=0)
        return false;
    const auto start=std::char_traits<char>::length(kPrefix);
    const auto dot=alias.find('.',start);
    const auto end=dot==std::string::npos?alias.size():dot;
    if(end==start)return now>600000;
    std::int64_t created=0;
    for(std::size_t i=start;i<end;++i){
        const unsigned char c=static_cast<unsigned char>(alias[i]);
        if(c<'0'||c>'9'||created>(std::numeric_limits<std::int64_t>::max()-9)/10)
            return now>600000; // historical cleanup for malformed inactive aliases
        created=created*10+(c-'0');
    }
    return created<=now && now-created>600000;
}
std::vector<std::string> keystoreAliasesToPurgeForEnrollmentLimit(
    const std::vector<std::string>& aliases,const std::string& active,
    std::size_t limit,std::size_t keepRecentInactive) {
    // A rejected enrollment still leaves its alias behind, so retries can
    // fill every slot inside the age-based purge window. Evicting the
    // oldest inactive aliases here keeps enrollment possible and lets the
    // real rejection reason surface instead of a masking limit error.
    if(limit==0 || aliases.size()<limit)return {};
    std::vector<std::string> inactive;
    for(const auto& alias:aliases){
        if(alias!=active && managedKeystoreAlias(alias))inactive.push_back(alias);
    }
    std::sort(inactive.begin(),inactive.end(),
        [](const std::string& a,const std::string& b){
            const auto createdA=keystoreAliasCreatedMillis(a);
            const auto createdB=keystoreAliasCreatedMillis(b);
            if(createdA!=createdB)return createdA<createdB;
            return a<b;
        });
    // Room for the alias about to be created: end below the limit.
    const std::size_t needed=aliases.size()-limit+1;
    const std::size_t evictable=inactive.size()>keepRecentInactive
        ? inactive.size()-keepRecentInactive : 0;
    const std::size_t count=std::min(needed,evictable);
    return std::vector<std::string>(inactive.begin(),inactive.begin()+count);
}
bool validEnrollmentChallenge(const std::string& challenge,const std::string& level){
    if(challenge.size()!=43 || (level!="tee" && level!="strongbox"))return false;
    return std::all_of(challenge.begin(),challenge.end(),urlChar);
}
bool validKeyClaim(const std::string& key) {
    return key.size()>=120 && key.size()<=128 &&
        std::all_of(key.begin(),key.end(),urlChar);
}
} // namespace spdecode
