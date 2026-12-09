#pragma once
#ifndef CALLER_ATTRIBUTION_H
#define CALLER_ATTRIBUTION_H

#include "pin.H"
#include <cstdint>

// Runtime provenance classification to distinguish normal Windows OS/CRT calls
// from genuine anti-instrumentation evasion attempts executed by the target
// sample (or its unpacked/injected code).
enum CallerOrigin
{
    ORIGIN_UNKNOWN = 0,
    ORIGIN_DBI_INTERNAL,      // Intel Pin / TOMWare internal code
    ORIGIN_SYSTEM_DLL,        // Windows OS / CRT DLLs (System32, SysWOW64, WinSxS)
    ORIGIN_USER_DLL,          // Non-system DLL shipped with the target
    ORIGIN_MAIN_EXECUTABLE,   // Target main executable (.exe)
    ORIGIN_DYNAMIC_CODE       // Unbacked memory (unpacked payload / shellcode / JIT)
};

struct CallerInfo
{
    CallerOrigin origin;
    bool isDirectSyscall;     // True if syscall instruction executed outside ntdll.dll
    bool isIndirectSyscall;   // True if jumped into mismatched ntdll syscall;ret gadget (SysWhispers3/Tartarus)
    ADDRINT callerIp;
};

void CallerAttribution_Init();
void CallerAttribution_OnImageLoad(IMG img);

CallerOrigin CallerAttribution_ClassifyAddress(ADDRINT ip);
bool CallerAttribution_IsTargetOrigin(CallerOrigin origin);
CallerInfo CallerAttribution_ClassifySyscall(CONTEXT* ctxt, ADDRINT sysnum = 0);
CallerOrigin CallerAttribution_ClassifyWinApiCaller(void* returnAddr, void* addrOfReturnAddr);
bool CallerAttribution_IsWinApiCallerTarget(void* returnAddr, void* addrOfReturnAddr);

#endif // CALLER_ATTRIBUTION_H
