#include "spdecode_runtime_guard.h"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#if defined(SPDECODE_ELF_GUARD)
#include "spdecode_code_integrity.h"
#endif

namespace spdecode {
namespace {
std::string readBounded(const char* path,std::size_t limit){
    std::ifstream stream(path,std::ios::binary);
    if(!stream)return {};
    std::string content;
    char buffer[4096];
    while(stream && content.size()<=limit){
        const auto n=static_cast<std::streamsize>(
            std::min<std::size_t>(sizeof(buffer),limit+1-content.size()));
        stream.read(buffer,n);
        content.append(buffer,static_cast<std::size_t>(stream.gcount()));
    }
    if(stream.bad() || content.size()>limit)return {};
    return content;
}
}
RuntimeEvidence runtimeEvidenceFromProc(const std::string& status,const std::string& maps){
    RuntimeEvidence result;
    std::istringstream stream(status);
    std::string line;
    while(std::getline(stream,line)){
        if(line.compare(0,10,"TracerPid:")!=0)continue;
        std::istringstream number(line.substr(10));
        std::string digits,extra;
        if(number>>digits && !(number>>extra) && !digits.empty() && digits.size()<=10 &&
           std::all_of(digits.begin(),digits.end(),[](unsigned char c){return std::isdigit(c);})){
            const auto pid=std::stoull(digits);
            if(pid<=static_cast<unsigned>(std::numeric_limits<int>::max())){
                result.evaluated|=StatusChecked;
                if(pid>0)result.signals|=Traced;
            }
        }
        break;
    }
    // Executable mappings of this process only. Names alone remain advisory.
    std::istringstream mappings(maps);
    bool any=false,malformed=false;
    while(std::getline(mappings,line)){
        if(line.empty())continue;
        std::istringstream fields(line);
        std::string range,perms,offset,rest;
        if(!(fields>>range>>perms>>offset) || range.find('-')==std::string::npos ||
           perms.size()!=4){malformed=true;continue;}
        any=true;
        if(perms[2]!='x')continue;
        std::getline(fields,rest);
        std::transform(rest.begin(),rest.end(),rest.begin(),
                       [](unsigned char c){return static_cast<char>(std::tolower(c));});
        // Instrumentation module markers, encoded so the names are
        // not plain literals in the ELF; decoded only for comparison.
        static const unsigned char markers[][24]={
            {117,21,241,213,176,135,125,87,51,92,247,206,170,138,105,95,100,26,231},
            {117,31,234,222,178,148,57,84,51,21,247,202,186,195,127,68},
            {117,31,234,222,178,148,57,82,53,20,254,219,227},
            {60,11,241,211,183,216,117,84,55,31,228},
            {61,12,245,154,188,134,57,95,61,30,224},
            {117,21,241,213,174,133,123,64,55,21,207,206,188,153,34,88,37},
            {54,10,232,216,165,144,112},
            {117,21,241,213,165,128,118,64,38,3,241,219,171,195,127,68},
            {117,21,241,213,181,140,112,90,51,46,227,218,172,158,120,89,43,29,237,137,181,138},
            {54,16,250,205,175,146,125,64,57},
            {54,16,250,197,191,135,97},
            {41,24,246,211,190,154,123,88},
            {54,16,250,192,190,148,120,86}};
        static const unsigned char marker_len[]={19,16,13,11,11,17,7,16,22,9,7,8,8};
        for(size_t n=0;n<sizeof(marker_len);n++){
            std::string marker;
            for(size_t i=0;i<marker_len[n];i++)
                marker.push_back(static_cast<char>(
                    markers[n][i]^((0x5A+i*31)&255)));
            if(rest.find(marker)!=std::string::npos){
                result.signals|=InstrumentationModule;break;
            }
        }
    }
    if(any&&!malformed)result.evaluated|=MapsChecked;
    return result;
}
RuntimeEvidence runtimeEvidence(){
    const auto start=std::chrono::steady_clock::now();
    RuntimeEvidence result;
#if defined(__linux__)
    result=runtimeEvidenceFromProc(readBounded("/proc/self/status",64*1024),
                                   readBounded("/proc/self/maps",2*1024*1024));
#if defined(SPDECODE_ELF_GUARD)
    const auto code=verifyOwnExecutable();
    if(code!=CodeIntegrity::Unknown)result.evaluated|=CodeChecked;
    if(code==CodeIntegrity::Changed)result.signals|=CodeChanged;
#endif
#endif
    result.elapsedMicros=static_cast<std::uint64_t>(std::chrono::duration_cast<
        std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count());
    return result;
}
std::string runtimeEvidenceJson(const RuntimeEvidence& e){
    return "{\"v\":1,\"signals\":"+std::to_string(e.signals)+",\"evaluated\":"+
        std::to_string(e.evaluated)+",\"elapsedUs\":"+
        std::to_string(std::min<std::uint64_t>(e.elapsedMicros,60000000))+"}";
}
int runtimeRiskFromProc(const std::string& status,const std::string& maps){
    return static_cast<int>(runtimeEvidenceFromProc(status,maps).signals);
}
int runtimeRisk(){return static_cast<int>(runtimeEvidence().signals);}
} // namespace spdecode
