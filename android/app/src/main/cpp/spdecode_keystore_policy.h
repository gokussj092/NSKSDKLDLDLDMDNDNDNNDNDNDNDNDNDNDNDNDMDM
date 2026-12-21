#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace spdecode {
bool managedKeystoreAlias(const std::string& alias);
std::vector<std::string> managedKeystoreAliases(const std::vector<std::string>& all);
std::string preferredKeystoreAlias(const std::vector<std::string>& managed);
bool shouldPurgeKeystoreAlias(const std::string& alias,
                             const std::string& active,
                             std::int64_t nowMillis);
// Oldest inactive aliases to erase so a new enrollment stays below limit.
// Never returns the active alias and keeps the keepRecentInactive newest
// inactive aliases (bearers issued for them may still be in flight). Empty
// when already below limit. Returned oldest first.
std::vector<std::string> keystoreAliasesToPurgeForEnrollmentLimit(
    const std::vector<std::string>& aliases,
    const std::string& active,
    std::size_t limit,
    std::size_t keepRecentInactive);
bool validEnrollmentChallenge(const std::string& challenge,
                              const std::string& level);
bool validKeyClaim(const std::string& key);
} // namespace spdecode
