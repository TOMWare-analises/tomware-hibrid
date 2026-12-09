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
    bool isApiForwarder; // kernel32 / kernelbase / psapi / winmm forwarding wrappers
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

static bool IsApiForwarderDll(const std::string& lowerPath)
{
    return lowerPath.find("\\kernel32.dll") != std::string::npos
        || lowerPath.find("\\kernelbase.dll") != std::string::npos
        || lowerPath.find("\\psapi.dll") != std::string::npos
        || lowerPath.find("\\winmm.dll") != std::string::npos
        || lowerPath.find("\\winmmbase.dll") != std::string::npos
        || lowerPath.find("\\advapi32.dll") != std::string::npos
        || lowerPath.find("\\sechost.dll") != std::string::npos
        || lowerPath.find("\\iphlpapi.dll") != std::string::npos
        || lowerPath.find("\\user32.dll") != std::string::npos;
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
    entry.isApiForwarder = IsApiForwarderDll(lowPath);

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

static bool LookupAddressEx(ADDRINT ip, CallerOrigin* outOrigin, bool* outIsNtdll, bool* outIsForwarder)
{
    if (ip == 0)
        return false;

    if (DbiRegistry_IsHiddenAddress(ip))
    {
        if (outOrigin) *outOrigin = ORIGIN_DBI_INTERNAL;
        if (outIsNtdll) *outIsNtdll = false;
        if (outIsForwarder) *outIsForwarder = false;
        return true;
    }

    PIN_GetLock(&g_attrLock, 1);
    for (size_t i = 0; i < g_imageRanges.size(); ++i)
    {
        if (ip >= g_imageRanges[i].low && ip < g_imageRanges[i].high)
        {
            if (outOrigin) *outOrigin = g_imageRanges[i].origin;
            if (outIsNtdll) *outIsNtdll = g_imageRanges[i].isNtdll;
            if (outIsForwarder) *outIsForwarder = g_imageRanges[i].isApiForwarder;
            PIN_ReleaseLock(&g_attrLock);
            return true;
        }
    }
    PIN_ReleaseLock(&g_attrLock);
    return false;
}

static bool LookupAddress(ADDRINT ip, CallerOrigin* outOrigin, bool* outIsNtdll)
{
    return LookupAddressEx(ip, outOrigin, outIsNtdll, nullptr);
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

// Detect indirect syscall gadgets (SysWhispers3 / Halo's & Tartarus' Gate):
// the caller sets EAX = desired SSN and jumps to a `syscall; ret` inside a DIFFERENT
// ntdll stub. Inspect up to 24 bytes preceding ip for `mov eax, <stubSsn>`.
static bool DetectIndirectSyscallGadget(ADDRINT ip, ADDRINT actualSysnum)
{
    if (ip < 0x10020 || actualSysnum == 0 || actualSysnum >= 0x4000)
        return false;

    uint8_t window[28];
    std::memset(window, 0, sizeof(window));
    const ADDRINT scanStart = ip - 24;
    if (PIN_SafeCopy(window, reinterpret_cast<const void*>(scanStart), sizeof(window)) < 24)
        return false;

#if defined(TARGET_IA32E) || defined(_WIN64)
    // x64 ntdll stub prologue: 4C 8B D1 B8 <ssn32>
    for (size_t i = 0; i + 8 <= 24; ++i)
    {
        if (window[i] == 0x4C && window[i + 1] == 0x8B && window[i + 2] == 0xD1 && window[i + 3] == 0xB8)
        {
            uint32_t stubSsn = 0;
            std::memcpy(&stubSsn, &window[i + 4], sizeof(stubSsn));
            if (stubSsn < 0x4000)
                return stubSsn != static_cast<uint32_t>(actualSysnum);
        }
    }
#else
    // x86 WoW64 ntdll stub prologue: B8 <ssn32> BA <wow64Transition>
    for (size_t i = 0; i + 6 <= 24; ++i)
    {
        if (window[i] == 0xB8 && window[i + 5] == 0xBA)
        {
            uint32_t stubSsn = 0;
            std::memcpy(&stubSsn, &window[i + 1], sizeof(stubSsn));
            if (stubSsn < 0x4000)
                return stubSsn != static_cast<uint32_t>(actualSysnum);
        }
    }
#endif
    return false;
}

CallerInfo CallerAttribution_ClassifySyscall(CONTEXT* ctxt, ADDRINT sysnum)
{
    CallerInfo info;
    info.origin = ORIGIN_SYSTEM_DLL;
    info.isDirectSyscall = false;
    info.isIndirectSyscall = false;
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
                if (isNtdll && i == 0 && DetectIndirectSyscallGadget(ip, sysnum))
                    info.isIndirectSyscall = true;
                return info;
            }
        }
    }

    info.origin = ORIGIN_SYSTEM_DLL;
    return info;
}

CallerOrigin CallerAttribution_ClassifyWinApiCaller(void* returnAddr, void* addrOfReturnAddr)
{
    const ADDRINT retIp = reinterpret_cast<ADDRINT>(returnAddr);
    if (retIp < 0x10000)
        return ORIGIN_UNKNOWN;

    CallerOrigin origin = ORIGIN_UNKNOWN;
    bool isNtdll = false;
    bool isForwarder = false;
    const bool known = LookupAddressEx(retIp, &origin, &isNtdll, &isForwarder);

    if (!known)
        return ORIGIN_DYNAMIC_CODE;

    if (CallerAttribution_IsTargetOrigin(origin))
        return origin;

    if (origin == ORIGIN_DBI_INTERNAL)
        return ORIGIN_DBI_INTERNAL;

    // If the immediate caller is a thin WinAPI forwarding stub (e.g. kernel32 -> kernelbase
    // or psapi -> kernel32), safely scan a small bounded window on the caller's stack to
    // recover the true invoking module without attributing OS/CRT internals (ntdll/ucrtbase).
    if (isForwarder && addrOfReturnAddr != nullptr)
    {
        ADDRINT stackSlots[12];
        std::memset(stackSlots, 0, sizeof(stackSlots));
        const size_t copied = PIN_SafeCopy(
            stackSlots,
            reinterpret_cast<const uint8_t*>(addrOfReturnAddr) + sizeof(ADDRINT),
            sizeof(stackSlots));
        const size_t slotCount = copied / sizeof(ADDRINT);

        for (size_t i = 0; i < slotCount; ++i)
        {
            const ADDRINT cand = stackSlots[i];
            if (cand < 0x10000)
                continue;
            CallerOrigin candOrigin = ORIGIN_UNKNOWN;
            bool candForwarder = false;
            if (LookupAddressEx(cand, &candOrigin, nullptr, &candForwarder))
            {
                if (CallerAttribution_IsTargetOrigin(candOrigin))
                    return candOrigin;
                // Stop if we hit a non-forwarder system DLL (e.g. ucrtbase/ntdll loader)
                // so OS/CRT calls that traverse kernel32 -> kernelbase stay ORIGIN_SYSTEM_DLL.
                if (candOrigin == ORIGIN_SYSTEM_DLL && !candForwarder)
                    return ORIGIN_SYSTEM_DLL;
            }
        }
    }

    return ORIGIN_SYSTEM_DLL;
}

bool CallerAttribution_IsWinApiCallerTarget(void* returnAddr, void* addrOfReturnAddr)
{
    return CallerAttribution_IsTargetOrigin(
        CallerAttribution_ClassifyWinApiCaller(returnAddr, addrOfReturnAddr));
}
