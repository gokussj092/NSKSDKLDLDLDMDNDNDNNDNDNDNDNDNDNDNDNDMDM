#include "../android/app/src/main/cpp/spdecode_keystore_policy.h"
#include <algorithm>
#include <cassert>
#include <iostream>
#include <string>
#include <vector>
int main(){
    using namespace spdecode;
    assert(managedKeystoreAlias("spdecode.transport.v2"));
    assert(managedKeystoreAlias("spdecode.transport.v3.1793370000000.AAAAAAAA"));
    assert(!managedKeystoreAlias("irrelevant"));
    const auto aliases=managedKeystoreAliases({"irrelevant","spdecode.transport.v2",
        "spdecode.transport.v3.1793370000000.AAAAAAAA",
        "spdecode.transport.v3.1793370000001.BBBBBBBB"});
    assert(aliases.size()==3);
    assert(preferredKeystoreAlias(aliases)=="spdecode.transport.v3.1793370000001.BBBBBBBB");
    assert(preferredKeystoreAlias({"spdecode.transport.v2"})=="spdecode.transport.v2");
    assert(preferredKeystoreAlias({}).empty());
    assert(shouldPurgeKeystoreAlias("spdecode.transport.v3.1000000000000.AAAAAAAA","",
                                   1000000600001LL));
    assert(!shouldPurgeKeystoreAlias("spdecode.transport.v3.1000000000000.AAAAAAAA","",
                                    1000000600000LL));
    assert(!shouldPurgeKeystoreAlias("spdecode.transport.v3.1000000000000.AAAAAAAA",
                                     "spdecode.transport.v3.1000000000000.AAAAAAAA",1000000900000LL));
    assert(shouldPurgeKeystoreAlias("spdecode.transport.v3.corrupt.AAAAAAAA","",1000000900000LL));
    assert(validEnrollmentChallenge(std::string(43,'A'),"tee"));
    assert(validEnrollmentChallenge(std::string(43,'A'),"strongbox"));
    assert(!validEnrollmentChallenge(std::string(42,'A'),"tee"));
    assert(!validEnrollmentChallenge(std::string(43,'A'),"none"));
    assert(validKeyClaim(std::string(120,'B')));
    assert(!validKeyClaim(std::string(119,'B')));
    // Enrollment-limit eviction: rejected enrollments leave one alias per
    // retry, so at the limit the oldest inactive aliases go first instead
    // of a hard CLOUD_KEY_ENROLLMENT_LIMIT until the 10-minute purge.
    const std::string active="spdecode.transport.v3.1000000007000.HHHHHHHH";
    const std::vector<std::string> full={
        "spdecode.transport.v2",
        "spdecode.transport.v3.1000000001000.AAAAAAAA",
        "spdecode.transport.v3.1000000002000.BBBBBBBB",
        "spdecode.transport.v3.1000000003000.CCCCCCCC",
        "spdecode.transport.v3.1000000004000.DDDDDDDD",
        "spdecode.transport.v3.1000000005000.EEEEEEEE",
        "spdecode.transport.v3.1000000006000.FFFFFFFF",
        active};
    // Below the limit nothing is evicted.
    assert(keystoreAliasesToPurgeForEnrollmentLimit(
        std::vector<std::string>(full.begin(),full.end()-1),active,8,2).empty());
    // Exactly at the limit: only the oldest (legacy) alias goes, leaving
    // room for the new enrollment; the 2 newest inactive are kept.
    const auto atLimit=keystoreAliasesToPurgeForEnrollmentLimit(full,active,8,2);
    assert(atLimit.size()==1);
    assert(atLimit[0]=="spdecode.transport.v2");
    // Over the limit: evict oldest first until below it, still keeping the
    // 2 newest inactive and never the active alias.
    auto over=full;
    over.push_back("spdecode.transport.v3.1000000008000.IIIIIIII");
    over.push_back("spdecode.transport.v3.1000000009000.JJJJJJJJ");
    const auto evicted=keystoreAliasesToPurgeForEnrollmentLimit(over,active,8,2);
    assert(evicted.size()==3);
    assert(evicted[0]=="spdecode.transport.v2");
    assert(evicted[1]=="spdecode.transport.v3.1000000001000.AAAAAAAA");
    assert(evicted[2]=="spdecode.transport.v3.1000000002000.BBBBBBBB");
    assert(std::find(evicted.begin(),evicted.end(),active)==evicted.end());
    assert(std::find(evicted.begin(),evicted.end(),
        "spdecode.transport.v3.1000000008000.IIIIIIII")==evicted.end());
    assert(std::find(evicted.begin(),evicted.end(),
        "spdecode.transport.v3.1000000009000.JJJJJJJJ")==evicted.end());
    // The active alias is protected even when it is the oldest.
    const auto activeOldest=keystoreAliasesToPurgeForEnrollmentLimit(
        full,"spdecode.transport.v2",8,2);
    assert(activeOldest.size()==1);
    assert(activeOldest[0]=="spdecode.transport.v3.1000000001000.AAAAAAAA");
    // Malformed inactive aliases sort oldest and are evicted first;
    // unmanaged aliases are never evicted.
    auto malformed=full;
    malformed[0]="spdecode.transport.v3.corrupt.AAAAAAAA";
    malformed.push_back("irrelevant");
    const auto malformedEvicted=keystoreAliasesToPurgeForEnrollmentLimit(
        malformed,active,8,2);
    assert(malformedEvicted.size()==2);
    assert(malformedEvicted[0]=="spdecode.transport.v3.corrupt.AAAAAAAA");
    assert(std::find(malformedEvicted.begin(),malformedEvicted.end(),
        "irrelevant")==malformedEvicted.end());
    std::cout<<"PASS native Keystore alias and enrollment policies\n";
}
