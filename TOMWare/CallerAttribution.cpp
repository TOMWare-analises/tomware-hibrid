#include "CallerAttribution.h"
#include "DbiArtifactRegistry.h"

#include <cstring>
#include <string>
#include <vector>

struct TrackedImageRange
{
    ADDRINT low;
    ADDRINT high;
    CallerOrigin origin;
    bool isNtdll;
};

static PIN_LOCK g_attrLock;
static bool g_attrInit = false;
static std::vector<TrackedImageRange> g_imageRanges;

static bool IsWindowsSystemPath(const std::string& lowerPath)
{
    return lowerPath.find("\\windows\\system32\\") != std::string::npos
        || lowerPath.find("\\windows\\syswow64\\") != std::string::npos
        || lowerPath.find("\\windows\\winsxs\\") != std::string::npos
        || lowerPath.find("\\windows\\microsoft.net\\") != std::string::npos;
}

void CallerAttribution_Init()
{
    if (g_attrInit)
        return;
    PIN_InitLock(&g_attrLock);
    g_attrInit = true;
}

void CallerAttribution_OnImageLoad(IMG img)
{
    if (!g_attrInit)
        CallerAttribution_Init();
    if (!IMG_Valid(img))
        return;

    const ADDRINT low = IMG_LowAddress(img);
    const ADDRINT high = IMG_HighAddress(img);
    if (high <= low)
        return;

    const std::string lowPath = DbiRegistry_ToLowerA(IMG_Name(img).c_str());

    TrackedImageRange entry;
    entry.low = low;
    entry.high = high;
    entry.isNtdll = (lowPath.find("\\ntdll.dll") != std::string::npos);

    if (DbiRegistry_IsHiddenPathA(lowPath.c_str()))
        entry.origin = ORIGIN_DBI_INTERNAL;
    else if (IMG_IsMainExecutable(img))
        entry.origin = ORIGIN_MAIN_EXECUTABLE;
    else if (IsWindowsSystemPath(lowPath))
        entry.origin = ORIGIN_SYSTEM_DLL;
    else
        entry.origin = ORIGIN_USER_DLL;

    PIN_GetLock(&g_attrLock, 1);
    g_imageRanges.push_back(entry);
    PIN_ReleaseLock(&g_attrLock);
}

static bool LookupAddress(ADDRINT ip, CallerOrigin* outOrigin, bool* outIsNtdll)
{
    if (ip == 0)
        return false;

    if (DbiRegistry_IsHiddenAddress(ip))
    {
        if (outOrigin) *outOrigin = ORIGIN_DBI_INTERNAL;
        if (outIsNtdll) *outIsNtdll = false;
        return true;
    }

    PIN_GetLock(&g_attrLock, 1);
    for (size_t i = 0; i < g_imageRanges.size(); ++i)
    {
        if (ip >= g_imageRanges[i].low && ip < g_imageRanges[i].high)
        {
            if (outOrigin) *outOrigin = g_imageRanges[i].origin;
            if (outIsNtdll) *outIsNtdll = g_imageRanges[i].isNtdll;
            PIN_ReleaseLock(&g_attrLock);
            return true;
        }
    }
    PIN_ReleaseLock(&g_attrLock);
    return false;
}

CallerOrigin CallerAttribution_ClassifyAddress(ADDRINT ip)
{
    if (ip < 0x10000)
        return ORIGIN_UNKNOWN;

    CallerOrigin origin = ORIGIN_UNKNOWN;
    if (LookupAddress(ip, &origin, nullptr))
        return origin;

    // Address is in executable user memory not backed by any loaded PE image:
    // characteristic of unpacked payloads, reflective DLLs, or shellcode.
    return ORIGIN_DYNAMIC_CODE;
}

bool CallerAttribution_IsTargetOrigin(CallerOrigin origin)
{
    return origin == ORIGIN_MAIN_EXECUTABLE
        || origin == ORIGIN_DYNAMIC_CODE
        || origin == ORIGIN_USER_DLL;
}

CallerInfo CallerAttribution_ClassifySyscall(CONTEXT* ctxt)
{
    CallerInfo info;
    info.origin = ORIGIN_SYSTEM_DLL;
    info.isDirectSyscall = false;
    info.callerIp = 0;

    if (!ctxt)
        return info;

    const ADDRINT ip = PIN_GetContextReg(ctxt, REG_INST_PTR);
    info.callerIp = ip;

    CallerOrigin ipOrigin = ORIGIN_UNKNOWN;
    bool isNtdll = false;
    const bool known = LookupAddress(ip, &ipOrigin, &isNtdll);

    if (!known)
    {
        // Syscall executed directly from unbacked memory (shellcode / unpacked code).
        info.origin = ORIGIN_DYNAMIC_CODE;
        info.isDirectSyscall = true;
        return info;
    }

    if (!isNtdll && CallerAttribution_IsTargetOrigin(ipOrigin))
    {
        // Direct syscall from main executable or user DLL (SysWhispers / Hell's Gate).
        info.origin = ipOrigin;
        info.isDirectSyscall = true;
        return info;
    }

    // Standard ntdll syscall stub: inspect top stack return addresses safely
    // to attribute whether the call originated from the target binary or OS/CRT.
    const ADDRINT sp = PIN_GetContextReg(ctxt, REG_STACK_PTR);
    ADDRINT stackSlots[16];
    std::memset(stackSlots, 0, sizeof(stackSlots));
    const size_t copied = PIN_SafeCopy(stackSlots, reinterpret_cast<const void*>(sp), sizeof(stackSlots));
    const size_t slotCount = copied / sizeof(ADDRINT);

    for (size_t i = 0; i < slotCount; ++i)
    {
        const ADDRINT cand = stackSlots[i];
        if (cand < 0x10000)
            continue;
        CallerOrigin candOrigin = ORIGIN_UNKNOWN;
        if (LookupAddress(cand, &candOrigin, nullptr))
        {
            if (CallerAttribution_IsTargetOrigin(candOrigin))
            {
                info.origin = candOrigin;
                info.callerIp = cand;
                return info;
            }
        }
    }

    info.origin = ORIGIN_SYSTEM_DLL;
    return info;
}
