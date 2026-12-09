#include "AntiDebugMask.h"
#include "CallerAttribution.h"
#include "DbiArtifactRegistry.h"
#include "SyscallDispatcher.h"
#include "TomwareLog.h"
#include "utils.h"
#include "ModuleCounters.h"

#include <cstring>
#include <intrin.h>
#include <string>

static bool g_adEnableStructural = false;
static bool g_adEnableTemporal = false;
static TLS_KEY g_fpuIpKey = INVALID_TLS_KEY;
static TLS_KEY g_fpuEnvEaKey = INVALID_TLS_KEY;

#if defined(TARGET_IA32E) || defined(_WIN64)
#define TOMWARE_PEB_OFFSET_PROCESSHEAP   0x30
#define TOMWARE_PEB_OFFSET_NTGLOBALFLAG  0xBC
#define TOMWARE_HEAP_OFFSET_FLAGS        0x70
#define TOMWARE_HEAP_OFFSET_FORCEFLAGS   0x74
#else
#define TOMWARE_PEB_OFFSET_PROCESSHEAP   0x18
#define TOMWARE_PEB_OFFSET_NTGLOBALFLAG  0x68
#define TOMWARE_HEAP_OFFSET_FLAGS        0x40
#define TOMWARE_HEAP_OFFSET_FORCEFLAGS   0x44
#endif

static WindowsAPI::BOOL(WINAPI* pIsDebuggerPresent)(void) = nullptr;
static WindowsAPI::BOOL(WINAPI* pCheckRemoteDebuggerPresent)(WindowsAPI::HANDLE, WindowsAPI::PBOOL) = nullptr;
static void(WINAPI* pOutputDebugStringA)(WindowsAPI::LPCSTR) = nullptr;
static void(WINAPI* pOutputDebugStringW)(WindowsAPI::LPCWSTR) = nullptr;
static WindowsAPI::DWORD(WINAPI* pTlsAlloc)(void) = nullptr;
static WindowsAPI::LPVOID(WINAPI* pTlsGetValue)(WindowsAPI::DWORD) = nullptr;

static PPEB TomwareCurrentPeb()
{
    return reinterpret_cast<PPEB>(WindowsAPI::NtCurrentTeb()->ProcessEnvironmentBlock);
}

static void SanitizeProcessHeapFlags(PPEB peb)
{
    if (!peb)
        return;

    PUCHAR pebBytes = reinterpret_cast<PUCHAR>(peb);
    void* processHeap = nullptr;
    if (PIN_SafeCopy(&processHeap, pebBytes + TOMWARE_PEB_OFFSET_PROCESSHEAP, sizeof(processHeap)) != sizeof(processHeap))
        return;
    if (!processHeap)
        return;

    PUCHAR heapBytes = reinterpret_cast<PUCHAR>(processHeap);
    PULONG pFlags = reinterpret_cast<PULONG>(heapBytes + TOMWARE_HEAP_OFFSET_FLAGS);
    PULONG pForceFlags = reinterpret_cast<PULONG>(heapBytes + TOMWARE_HEAP_OFFSET_FORCEFLAGS);

    // Clear debug heap bits:
    //   HEAP_TAIL_CHECKING_ENABLED (0x20)
    //   HEAP_FREE_CHECKING_ENABLED (0x40)
    //   HEAP_VALIDATE_PARAMETERS_ENABLED (0x40000000)
    const ULONG debugHeapMask = 0x40000060UL;
    if (PIN_CheckWriteAccess(pFlags))
    {
        ULONG cur = *pFlags;
        if ((cur & debugHeapMask) != 0)
            *pFlags = (cur & ~debugHeapMask) | 0x2UL; // preserve HEAP_GROWABLE
    }
    if (PIN_CheckWriteAccess(pForceFlags))
    {
        if (*pForceFlags != 0)
            *pForceFlags = 0;
    }
}

static void SanitizePeb(PPEB peb)
{
    if (!peb)
        return;

    int bdBefore = peb->BeingDebugged;
    peb->BeingDebugged = 0;
    int bdAfter = peb->BeingDebugged;

    unsigned long ntgBefore = 0;
    unsigned long ntgAfter = 0;
    bool fault = false;

    PULONG ntGlobalFlag = reinterpret_cast<PULONG>(
        reinterpret_cast<PUCHAR>(peb) + TOMWARE_PEB_OFFSET_NTGLOBALFLAG);
    if (PIN_CheckWriteAccess(ntGlobalFlag))
    {
        ntgBefore = *ntGlobalFlag;
        *ntGlobalFlag = 0;
        ntgAfter = *ntGlobalFlag;
    }
    else
    {
        fault = true;
    }

    SanitizeProcessHeapFlags(peb);
    ModuleCounters_AntiDebug_OnSanitize(bdBefore, bdAfter, ntgBefore, ntgAfter, fault);
}

static void SimulateDebugPeb(PPEB peb)
{
    if (!peb)
        return;

    peb->BeingDebugged = 1;

    PULONG ntGlobalFlag = reinterpret_cast<PULONG>(
        reinterpret_cast<PUCHAR>(peb) + TOMWARE_PEB_OFFSET_NTGLOBALFLAG);
    if (PIN_CheckWriteAccess(ntGlobalFlag))
        *ntGlobalFlag |= 0x70;
}

// -----------------------------------------------------------------------------
// Layer 2: WinAPI hooks (JIT-transparent — no inline byte patching)
// -----------------------------------------------------------------------------

static WindowsAPI::BOOL WINAPI Hook_IsDebuggerPresent()
{
    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    ModuleCounters_AntiDebug_OnSyscallMasked();
    ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DEBUG_FLAG, isTarget, false, true);
    return FALSE;
}

static WindowsAPI::BOOL WINAPI Hook_CheckRemoteDebuggerPresent(
    WindowsAPI::HANDLE hProcess,
    WindowsAPI::PBOOL pbDebuggerPresent)
{
    if (pbDebuggerPresent && DbiRegistry_IsCurrentProcessHandle(hProcess))
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        if (PIN_CheckWriteAccess(pbDebuggerPresent))
            *pbDebuggerPresent = FALSE;
        ModuleCounters_AntiDebug_OnSyscallMasked();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DEBUG_FLAG, isTarget, false, true);
        return TRUE;
    }
    return pCheckRemoteDebuggerPresent ? pCheckRemoteDebuggerPresent(hProcess, pbDebuggerPresent) : FALSE;
}

static void WINAPI Hook_OutputDebugStringA(WindowsAPI::LPCSTR lpOutputString)
{
    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    const WindowsAPI::DWORD savedErr = WindowsAPI::GetLastError();
    if (pOutputDebugStringA)
        pOutputDebugStringA(lpOutputString);
    // Preserve last-error state to defeat OutputDebugString + GetLastError anti-debug checks.
    WindowsAPI::SetLastError(savedErr);
    ModuleCounters_AntiDebug_OnSyscallMasked();
    ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DEBUG_FLAG, isTarget, false, true);
}

static void WINAPI Hook_OutputDebugStringW(WindowsAPI::LPCWSTR lpOutputString)
{
    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    const WindowsAPI::DWORD savedErr = WindowsAPI::GetLastError();
    if (pOutputDebugStringW)
        pOutputDebugStringW(lpOutputString);
    WindowsAPI::SetLastError(savedErr);
    ModuleCounters_AntiDebug_OnSyscallMasked();
    ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DEBUG_FLAG, isTarget, false, true);
}

static WindowsAPI::DWORD WINAPI Hook_TlsAlloc()
{
    WindowsAPI::DWORD slot = pTlsAlloc ? pTlsAlloc() : TLS_OUT_OF_INDEXES;
    ModuleCounters_Taxonomy_Record(TAX_THREAD_LOCAL_STORAGE, slot != TLS_OUT_OF_INDEXES);
    return slot;
}

static WindowsAPI::LPVOID WINAPI Hook_TlsGetValue(WindowsAPI::DWORD dwTlsIndex)
{
    WindowsAPI::LPVOID val = pTlsGetValue ? pTlsGetValue(dwTlsIndex) : nullptr;
    if (val != nullptr && DbiRegistry_IsHiddenAddress(reinterpret_cast<ADDRINT>(val)))
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_THREAD_LOCAL_STORAGE, isTarget, false, true);
        return nullptr;
    }
    return val;
}

static void PatchApiSafe(IMG img, const char* name, AFUNPTR hook, AFUNPTR* save)
{
    if (!save || *save != nullptr)
        return;
    RTN rtn = RTN_FindByName(img, name);
    if (!RTN_Valid(rtn))
        return;
    *save = RTN_Replace(rtn, hook);
}

static VOID AntiDebugMask_ImageLoad(IMG img, VOID*)
{
    const std::string low = DbiRegistry_ToLowerA(IMG_Name(img).c_str());
    const bool isKernelBase = (low.find("kernelbase.dll") != std::string::npos);
    const bool isKernel32 = (low.find("kernel32.dll") != std::string::npos);
    if (!isKernelBase && !isKernel32)
        return;

    PatchApiSafe(img, "IsDebuggerPresent", AFUNPTR(Hook_IsDebuggerPresent),
        reinterpret_cast<AFUNPTR*>(&pIsDebuggerPresent));
    PatchApiSafe(img, "CheckRemoteDebuggerPresent", AFUNPTR(Hook_CheckRemoteDebuggerPresent),
        reinterpret_cast<AFUNPTR*>(&pCheckRemoteDebuggerPresent));
    PatchApiSafe(img, "OutputDebugStringA", AFUNPTR(Hook_OutputDebugStringA),
        reinterpret_cast<AFUNPTR*>(&pOutputDebugStringA));
    PatchApiSafe(img, "OutputDebugStringW", AFUNPTR(Hook_OutputDebugStringW),
        reinterpret_cast<AFUNPTR*>(&pOutputDebugStringW));
    PatchApiSafe(img, "TlsAlloc", AFUNPTR(Hook_TlsAlloc),
        reinterpret_cast<AFUNPTR*>(&pTlsAlloc));
    PatchApiSafe(img, "TlsGetValue", AFUNPTR(Hook_TlsGetValue),
        reinterpret_cast<AFUNPTR*>(&pTlsGetValue));
}

// -----------------------------------------------------------------------------
// Layer 3: Syscall-level interception (defeats direct syscalls / ntdll unhooking)
// -----------------------------------------------------------------------------

static void OnNtQueryInformationProcessExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT retVal)
{
    const WindowsAPI::HANDLE hProc = reinterpret_cast<WindowsAPI::HANDLE>(state->args[0]);
    const ULONG infoClass = static_cast<ULONG>(state->args[1]);
    void* infoBuf = reinterpret_cast<void*>(state->args[2]);
    const ULONG infoLen = static_cast<ULONG>(state->args[3]);
    ULONG* retLen = reinterpret_cast<ULONG*>(state->args[4]);

    if (!DbiRegistry_IsCurrentProcessHandle(hProc) || !infoBuf)
        return;

    const bool isTarget = CallerAttribution_IsTargetOrigin(state->callerOrigin);

    if (infoClass == static_cast<ULONG>(ProcessDebugPort) && infoLen >= sizeof(ULONG_PTR))
    {
        ULONG_PTR zero = 0;
        PIN_SafeCopy(infoBuf, &zero, sizeof(zero));
        if (retLen && PIN_CheckWriteAccess(retLen))
            *retLen = static_cast<ULONG>(sizeof(zero));
        state->overrideReturn = true;
        state->forcedReturnValue = static_cast<ADDRINT>(STATUS_SUCCESS);
        ModuleCounters_AntiDebug_OnSyscallMasked();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DEBUG_FLAG, isTarget, state->isDirectSyscall, true);
    }
    else if (infoClass == static_cast<ULONG>(ProcessDebugObjectHandle) && infoLen >= sizeof(HANDLE))
    {
        HANDLE zero = nullptr;
        PIN_SafeCopy(infoBuf, &zero, sizeof(zero));
        if (retLen && PIN_CheckWriteAccess(retLen))
            *retLen = 0;
        state->overrideReturn = true;
        state->forcedReturnValue = static_cast<ADDRINT>(STATUS_PORT_NOT_SET);
        ModuleCounters_AntiDebug_OnSyscallMasked();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DEBUG_FLAG, isTarget, state->isDirectSyscall, true);
    }
    else if (infoClass == static_cast<ULONG>(ProcessDebugFlags) && infoLen >= sizeof(ULONG))
    {
        // ProcessDebugFlags == 1 means NoDebugInherit (process is NOT being debugged).
        ULONG noDebug = 1;
        PIN_SafeCopy(infoBuf, &noDebug, sizeof(noDebug));
        if (retLen && PIN_CheckWriteAccess(retLen))
            *retLen = static_cast<ULONG>(sizeof(noDebug));
        state->overrideReturn = true;
        state->forcedReturnValue = static_cast<ADDRINT>(STATUS_SUCCESS);
        ModuleCounters_AntiDebug_OnSyscallMasked();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DEBUG_FLAG, isTarget, state->isDirectSyscall, true);
    }
#if defined(TARGET_IA32E)
    else if (infoClass == static_cast<ULONG>(ProcessWow64Information) && infoLen >= sizeof(ULONG_PTR))
    {
        // Native x64 process: Wow64 PEB pointer must be 0. Themida RESEARCH_BACKLOG —
        // safe scalar spoof only on IA32E; do not force 0 under true WoW64 without a 32-bit oracle.
        ULONG_PTR zero = 0;
        PIN_SafeCopy(infoBuf, &zero, sizeof(zero));
        if (retLen && PIN_CheckWriteAccess(retLen))
            *retLen = static_cast<ULONG>(sizeof(zero));
        state->overrideReturn = true;
        state->forcedReturnValue = static_cast<ADDRINT>(STATUS_SUCCESS);
        ModuleCounters_AntiDebug_OnSyscallMasked();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DEBUG_FLAG, isTarget, state->isDirectSyscall, true);
    }
#endif
    (void)retVal;
}

static void OnNtSetInformationThreadEntry(
    THREADID, CONTEXT* ctxt, SYSCALL_STANDARD std, SyscallCallState* state)
{
    const ULONG infoClass = static_cast<ULONG>(state->args[1]);
    if (infoClass == static_cast<ULONG>(ThreadHideFromDebugger))
    {
        // Neutralize ThreadHideFromDebugger before kernel execution by passing an
        // invalid handle, then spoof STATUS_SUCCESS on exit so the target believes
        // the call succeeded while Pin retains full control.
        state->userData[0] = 1;
        PIN_SetSyscallArgument(ctxt, std, 0, static_cast<ADDRINT>(0));
    }
}

static void OnNtSetInformationThreadExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT)
{
    if (state->userData[0] == 1)
    {
        state->overrideReturn = true;
        state->forcedReturnValue = static_cast<ADDRINT>(STATUS_SUCCESS);
        ModuleCounters_AntiDebug_OnSyscallMasked();
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DEBUG_FLAG,
            CallerAttribution_IsTargetOrigin(state->callerOrigin),
            state->isDirectSyscall,
            true);
    }
}

static void OnNtQuerySystemInformationExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT retVal)
{
    if (static_cast<NTSTATUS>(retVal) != STATUS_SUCCESS)
        return;

    const ULONG infoClass = static_cast<ULONG>(state->args[0]);
    void* buf = reinterpret_cast<void*>(state->args[1]);
    const ULONG len = static_cast<ULONG>(state->args[2]);

    if (infoClass == static_cast<ULONG>(SystemKernelDebuggerInformation)
        && buf && len >= sizeof(TOMWARE_SYSTEM_KERNEL_DEBUGGER_INFORMATION))
    {
        TOMWARE_SYSTEM_KERNEL_DEBUGGER_INFORMATION kdInfo;
        kdInfo.KernelDebuggerEnabled = 0;
        kdInfo.KernelDebuggerNotPresent = 1;
        PIN_SafeCopy(buf, &kdInfo, sizeof(kdInfo));
        ModuleCounters_AntiDebug_OnSyscallMasked();
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DEBUG_FLAG,
            CallerAttribution_IsTargetOrigin(state->callerOrigin),
            state->isDirectSyscall,
            true);
    }
}

static void OnNtGetContextThreadExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT retVal)
{
    if (static_cast<NTSTATUS>(retVal) != STATUS_SUCCESS)
        return;

    WindowsAPI::PCONTEXT pCtx = reinterpret_cast<WindowsAPI::PCONTEXT>(state->args[1]);
    if (!pCtx)
        return;

    WindowsAPI::CONTEXT localCtx;
    if (PIN_SafeCopy(&localCtx, pCtx, sizeof(localCtx)) != sizeof(localCtx))
        return;

    if ((localCtx.ContextFlags & CONTEXT_DEBUG_REGISTERS) != 0)
    {
        localCtx.Dr0 = 0;
        localCtx.Dr1 = 0;
        localCtx.Dr2 = 0;
        localCtx.Dr3 = 0;
        localCtx.Dr6 = 0;
        localCtx.Dr7 = 0;
        PIN_SafeCopy(pCtx, &localCtx, sizeof(localCtx));
        ModuleCounters_AntiDebug_OnSyscallMasked();
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DEBUG_FLAG,
            CallerAttribution_IsTargetOrigin(state->callerOrigin),
            state->isDirectSyscall,
            true);
    }
}

// Peekaboo (JISA 2025) / Evasion Games (ACM TOPS): NtQueryObject(ObjectType[s]Information)
// exposes active DebugObject count even when IsDebuggerPresent is masked.
struct TomwareObjectTypeInfoPrefix
{
    UNICODE_STRING TypeName;
    ULONG TotalNumberOfObjects;
    ULONG TotalNumberOfHandles;
};

static bool IsDebugObjectTypeName(const UNICODE_STRING& us)
{
    // "DebugObject" is 11 UTF-16 chars (22 bytes).
    if (!us.Buffer || us.Length != 22)
        return false;
    wchar_t buf[12] = { 0 };
    if (PIN_SafeCopy(buf, us.Buffer, 22) != 22)
        return false;
    const std::wstring low = DbiRegistry_ToLowerW(buf);
    return low == L"debugobject";
}

static bool ScrubDebugObjectEntry(ADDRINT entryAddr, ADDRINT bufEnd, ADDRINT* outNextAddr)
{
    if (entryAddr + sizeof(TomwareObjectTypeInfoPrefix) > bufEnd)
        return false;
    TomwareObjectTypeInfoPrefix local;
    if (PIN_SafeCopy(&local, reinterpret_cast<const void*>(entryAddr), sizeof(local)) != sizeof(local))
        return false;

    bool masked = false;
    if (IsDebugObjectTypeName(local.TypeName))
    {
        if (local.TotalNumberOfObjects != 0 || local.TotalNumberOfHandles != 0)
        {
            local.TotalNumberOfObjects = 0;
            local.TotalNumberOfHandles = 0;
            PIN_SafeCopy(reinterpret_cast<void*>(entryAddr), &local, sizeof(local));
            masked = true;
        }
    }

    if (outNextAddr)
    {
        const ADDRINT nameBuf = reinterpret_cast<ADDRINT>(local.TypeName.Buffer);
        const ADDRINT alignMask = static_cast<ADDRINT>(sizeof(ADDRINT) - 1);
        if (nameBuf >= entryAddr + sizeof(TomwareObjectTypeInfoPrefix) && nameBuf < bufEnd)
        {
            ADDRINT next = nameBuf + local.TypeName.MaximumLength;
            next = (next + alignMask) & ~alignMask;
            *outNextAddr = (next > entryAddr && next < bufEnd) ? next : bufEnd;
        }
        else
        {
            *outNextAddr = bufEnd;
        }
    }
    return masked;
}

static void OnNtQueryObjectExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT retVal)
{
    if (static_cast<NTSTATUS>(retVal) != STATUS_SUCCESS)
        return;

    const ULONG infoClass = static_cast<ULONG>(state->args[1]);
    const ADDRINT bufAddr = state->args[2];
    const ULONG bufLen = static_cast<ULONG>(state->args[3]);
    if (bufAddr == 0 || bufLen < sizeof(TomwareObjectTypeInfoPrefix))
        return;
    const ADDRINT bufEnd = bufAddr + bufLen;
    if (bufEnd < bufAddr)
        return;

    bool masked = false;
    if (infoClass == 2) // ObjectTypeInformation
    {
        masked = ScrubDebugObjectEntry(bufAddr, bufEnd, nullptr);
    }
    else if (infoClass == 3 && bufLen >= sizeof(ADDRINT) + sizeof(TomwareObjectTypeInfoPrefix))
    {
        // ObjectTypesInformation: ULONG NumberOfTypes padded to pointer size, then entries
        ULONG numTypes = 0;
        if (PIN_SafeCopy(&numTypes, reinterpret_cast<const void*>(bufAddr), sizeof(numTypes)) != sizeof(numTypes))
            return;
        if (numTypes > 256)
            numTypes = 256;
        ADDRINT cur = bufAddr + sizeof(ADDRINT);
        for (ULONG i = 0; i < numTypes && cur + sizeof(TomwareObjectTypeInfoPrefix) <= bufEnd; ++i)
        {
            ADDRINT next = bufEnd;
            if (ScrubDebugObjectEntry(cur, bufEnd, &next))
                masked = true;
            if (next <= cur)
                break;
            cur = next;
        }
    }

    if (masked)
    {
        ModuleCounters_AntiDebug_OnSyscallMasked();
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DEBUG_FLAG,
            CallerAttribution_IsTargetOrigin(state->callerOrigin),
            state->isDirectSyscall,
            true);
    }
}

// Evasion Games (ACM TOPS Table 6): strip THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER (0x04)
// on NtCreateThreadEx before kernel execution so new threads remain observable.
static void OnNtCreateThreadExEntry(
    THREADID, CONTEXT* ctxt, SYSCALL_STANDARD std, SyscallCallState* state)
{
    const ADDRINT createFlags = PIN_GetSyscallArgument(ctxt, std, 6);
    const ADDRINT kHideFromDebugger = static_cast<ADDRINT>(0x00000004);
    if ((createFlags & kHideFromDebugger) != 0)
    {
        state->userData[0] = 1;
        PIN_SetSyscallArgument(ctxt, std, 6, createFlags & ~kHideFromDebugger);
    }
}

static void OnNtCreateThreadExExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT)
{
    if (state->userData[0] == 1)
    {
        ModuleCounters_AntiDebug_OnSyscallMasked();
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DEBUG_FLAG,
            CallerAttribution_IsTargetOrigin(state->callerOrigin),
            state->isDirectSyscall || state->isIndirectSyscall,
            true);
    }
}

// L1 (Peekaboo JISA 2025 / Evasion Games ACM TOPS 2025): invalid-handle NtClose
// anti-debug probe (raises STATUS_INVALID_HANDLE exception under an attached debugger).
static void OnNtCloseExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT retVal)
{
    const NTSTATUS status = static_cast<NTSTATUS>(retVal);
    if (status == static_cast<NTSTATUS>(0xC0000008L)
        && CallerAttribution_IsTargetOrigin(state->callerOrigin))
    {
        ModuleCounters_AntiDebug_OnSyscallMasked();
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DEBUG_FLAG,
            true,
            state->isDirectSyscall || state->isIndirectSyscall,
            true);
    }
}

// L7 (Evasion Games ACM TOPS 2025 Table 6): NtSetContextThread hardware debug
// register manipulation (CONTEXT_DEBUG_REGISTERS bit 0x10).
static void OnNtSetContextThreadEntry(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state)
{
    if (!CallerAttribution_IsTargetOrigin(state->callerOrigin))
        return;

    const ADDRINT ctxPtr = state->args[1];
    if (ctxPtr == 0)
        return;

    WindowsAPI::CONTEXT localCtx;
    std::memset(&localCtx, 0, sizeof(localCtx));
    if (PIN_SafeCopy(&localCtx, reinterpret_cast<const void*>(ctxPtr), sizeof(localCtx))
        != sizeof(localCtx))
        return;

    // Bit 0x10 is the architecture-independent CONTEXT_DEBUG_REGISTERS mask bit on x86/x64.
    if ((localCtx.ContextFlags & 0x00000010U) != 0)
    {
        state->userData[0] = 1;
    }
}

static void OnNtSetContextThreadExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT retVal)
{
    if (state->userData[0] == 1 && static_cast<NTSTATUS>(retVal) == STATUS_SUCCESS)
    {
        ModuleCounters_AntiDebug_OnSyscallMasked();
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DEBUG_FLAG,
            true,
            state->isDirectSyscall || state->isIndirectSyscall,
            true);
    }
}

// -----------------------------------------------------------------------------
// Layer 4: Instruction-level trap interception (Unsupported Behaviors:
//          INT 2D / ICEBP & Park & Park 2024 Alg. 8 FPU State FLDZ/FSTENV)
// -----------------------------------------------------------------------------

static VOID OnAntiDebugTrapHit(ADDRINT insAddr)
{
    const bool isTarget = CallerAttribution_IsTargetOrigin(
        CallerAttribution_ClassifyAddress(insAddr));
    ModuleCounters_AntiDebug_OnTrapNeutralized();
    ModuleCounters_Taxonomy_RecordWithOrigin(TAX_UNSUPPORTED_BEHAVIORS, isTarget, false, true);
}

static VOID OnFpuInstruction(THREADID tid, ADDRINT insAddr)
{
    if (g_fpuIpKey != INVALID_TLS_KEY)
        PIN_SetThreadData(g_fpuIpKey, reinterpret_cast<void*>(insAddr), tid);
}

static VOID OnFstenvBefore(THREADID tid, ADDRINT writeEa)
{
    if (g_fpuEnvEaKey != INVALID_TLS_KEY)
        PIN_SetThreadData(g_fpuEnvEaKey, reinterpret_cast<void*>(writeEa), tid);
}

static VOID OnFstenvAfter(THREADID tid, ADDRINT insAddr)
{
    if (g_fpuIpKey == INVALID_TLS_KEY || g_fpuEnvEaKey == INVALID_TLS_KEY)
        return;

    const ADDRINT realFpuIp = reinterpret_cast<ADDRINT>(PIN_GetThreadData(g_fpuIpKey, tid));
    const ADDRINT envEa = reinterpret_cast<ADDRINT>(PIN_GetThreadData(g_fpuEnvEaKey, tid));
    if (realFpuIp == 0 || envEa == 0)
        return;

    // FNSTENV protected-mode layout is 28 bytes with FPU IP at +0x0C on both IA-32 and
    // Intel 64 (IA32E uses the same 32-bit protected-mode image for FNSTENV).
    uint32_t savedIp32 = 0;
    uint32_t* ipField = reinterpret_cast<uint32_t*>(envEa + 0x0C);
    if (PIN_SafeCopy(&savedIp32, ipField, sizeof(savedIp32)) == sizeof(savedIp32))
    {
        const uint32_t expectedIp32 = static_cast<uint32_t>(realFpuIp & 0xFFFFFFFFULL);
        if (savedIp32 != expectedIp32)
        {
            PIN_SafeCopy(ipField, &expectedIp32, sizeof(expectedIp32));
            const bool isTarget = CallerAttribution_IsTargetOrigin(
                CallerAttribution_ClassifyAddress(insAddr));
            ModuleCounters_AntiDebug_OnTrapNeutralized();
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_UNSUPPORTED_BEHAVIORS, isTarget, false, true);
        }
    }
}

// -----------------------------------------------------------------------------
// Anti-VM CPUID spoofing (pinVMShield parity inside Transp-Structural -ms):
//   - Leaf 0x1: clear ECX bit 31 (Hypervisor Present bit).
//   - Leaf 0x40000000..0x4000000F: zero hypervisor vendor signature (VMware,
//     VBox, KVM, Microsoft Hv, QEMU) so guest sees bare-metal semantics.
// -----------------------------------------------------------------------------
static PIN_LOCK g_cpuidLock;
static bool g_cpuidLockInit = false;
static uint32_t g_lastCpuidLeaf[1024] = { 0 };

static VOID PIN_FAST_ANALYSIS_CALL OnCpuidBefore(THREADID tid, ADDRINT eaxVal)
{
    if (!g_adEnableStructural)
        return;
    if (tid < 1024)
        g_lastCpuidLeaf[tid] = static_cast<uint32_t>(eaxVal & 0xFFFFFFFFU);
}

static VOID OnCpuidAfter(THREADID tid, CONTEXT* ctxt, ADDRINT ip)
{
    if (!g_adEnableStructural || !ctxt)
        return;
    const uint32_t leaf = (tid < 1024) ? g_lastCpuidLeaf[tid] : 0;

    if (leaf == 1U)
    {
        ADDRINT ecx = PIN_GetContextReg(ctxt, REG_GCX);
        if (ecx & (static_cast<ADDRINT>(1) << 31))
        {
            // Silently clear the Hypervisor Present bit (ECX[31]) without flagging
            // benign CRT CPU-feature detection (__isa_available_init) as evasion.
            ecx &= ~(static_cast<ADDRINT>(1) << 31);
            PIN_SetContextReg(ctxt, REG_GCX, ecx);
            PIN_ExecuteAt(ctxt);
        }
    }
    else if (leaf >= 0x40000000U && leaf <= 0x4000000FU)
    {
        PIN_SetContextReg(ctxt, REG_GAX, 0);
        PIN_SetContextReg(ctxt, REG_GBX, 0);
        PIN_SetContextReg(ctxt, REG_GCX, 0);
        PIN_SetContextReg(ctxt, REG_GDX, 0);
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DBI_FINGERPRINTS, CallerAttribution_IsTargetOrigin(CallerAttribution_ClassifyAddress(ip)), false, true);
        PIN_ExecuteAt(ctxt);
    }
}

// Temporal transparency (-mt): INT 2D / ICEBP / Park&Park FPU IP rewrite.
static VOID AntiDebugMask_InstrumentTemporal(INS ins, VOID*)
{
    const OPCODE op = INS_Opcode(ins);
    if (op == XED_ICLASS_INT)
    {
        // INT 2D (0xCD 0x2D) is a classic anti-debug/anti-DBI trap.
        if (INS_OperandCount(ins) > 0 && INS_OperandIsImmediate(ins, 0))
        {
            if (INS_OperandImmediate(ins, 0) == 0x2D)
            {
                INS_InsertCall(ins, IPOINT_BEFORE, AFUNPTR(OnAntiDebugTrapHit),
                    IARG_INST_PTR, IARG_END);
            }
        }
    }
    else if (op == XED_ICLASS_INT1)
    {
        // ICEBP (0xF1) anti-debug / anti-DBI single-step trap.
        INS_InsertCall(ins, IPOINT_BEFORE, AFUNPTR(OnAntiDebugTrapHit),
            IARG_INST_PTR, IARG_END);
    }
    else if (op == XED_ICLASS_FLDZ || op == XED_ICLASS_FLD1 || op == XED_ICLASS_FNOP)
    {
        // Park & Park (2024) Alg. 8: track real application IP of FPU instructions.
        INS_InsertCall(ins, IPOINT_BEFORE, AFUNPTR(OnFpuInstruction),
            IARG_THREAD_ID, IARG_INST_PTR, IARG_END);
    }
    else if (op == XED_ICLASS_FNSTENV
        && INS_IsMemoryWrite(ins) && INS_IsValidForIpointAfter(ins))
    {
        INS_InsertCall(ins, IPOINT_BEFORE, AFUNPTR(OnFstenvBefore),
            IARG_THREAD_ID, IARG_MEMORYWRITE_EA, IARG_END);
        INS_InsertCall(ins, IPOINT_AFTER, AFUNPTR(OnFstenvAfter),
            IARG_THREAD_ID, IARG_INST_PTR, IARG_END);
    }
}

// Structural transparency (-ms): Anti-VM CPUID + RDMSR (pinVMShield-class).
// Must NOT depend on -mt.
static uint32_t g_lastMsrIndex[1024] = { 0 };

static VOID PIN_FAST_ANALYSIS_CALL OnRdmsrBefore(THREADID tid, ADDRINT ecxVal)
{
    if (!g_adEnableStructural)
        return;
    if (tid < 1024)
        g_lastMsrIndex[tid] = static_cast<uint32_t>(ecxVal & 0xFFFFFFFFU);
}

static VOID OnRdmsrAfter(THREADID tid, CONTEXT* ctxt, ADDRINT ip)
{
    if (!g_adEnableStructural || !ctxt)
        return;
    const uint32_t msr = (tid < 1024) ? g_lastMsrIndex[tid] : 0;
    // Hypervisor MSR range (Intel SDM): 0x40000000–0x400000FF
    if (msr < 0x40000000U || msr > 0x400000FFU)
        return;
    PIN_SetContextReg(ctxt, REG_GAX, 0);
    PIN_SetContextReg(ctxt, REG_GDX, 0);
    ModuleCounters_Taxonomy_RecordWithOrigin(
        TAX_DBI_FINGERPRINTS,
        CallerAttribution_IsTargetOrigin(CallerAttribution_ClassifyAddress(ip)),
        false, true);
    PIN_ExecuteAt(ctxt);
}

// L9 (Arancino DIMVA 2017 / Filho DTRAP 2022 / Evasion Games TOPS 2025):
// Direct reads to KUSER_SHARED_DATA (0x7FFE0000) bypass API & syscall hooks.
// Phase A (SkewMask-safe): JIT-time static displacement check ONLY in target code
// (0% runtime overhead on OS/CRT and non-KUSER instructions).
static VOID OnKuserKdDebuggerReadAfter(CONTEXT* ctxt, UINT32 regId, ADDRINT ip)
{
    if (!g_adEnableStructural || !ctxt)
        return;
    const REG dstReg = static_cast<REG>(regId);
    if (REG_valid(dstReg) && REG_is_gr(dstReg))
    {
        PIN_SetContextReg(ctxt, dstReg, 0);
        ModuleCounters_AntiDebug_OnSyscallMasked();
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DEBUG_FLAG,
            CallerAttribution_IsTargetOrigin(CallerAttribution_ClassifyAddress(ip)),
            false,
            true);
        PIN_ExecuteAt(ctxt);
    }
}

static VOID OnKuserDirectReadObserved(ADDRINT ip, UINT32 kind)
{
    if (!g_adEnableStructural)
        return;
    const bool isTarget = CallerAttribution_IsTargetOrigin(CallerAttribution_ClassifyAddress(ip));
    if (!isTarget)
        return;
    if (kind == 1U)
    {
        ModuleCounters_AntiDebug_OnSyscallMasked();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DEBUG_FLAG, true, false, true);
    }
    else if (kind == 2U)
    {
        // Timing field read (InterruptTime +0x008 / SystemTime +0x014 / TickCountQuad +0x320):
        // Phase A structural observation only (stays strictly within -ms / TAX_DBI_FINGERPRINTS
        // to preserve -ms/-mo orthogonality without touching SkewMask.cpp / N=30).
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, true, false, false);
    }
}

static VOID AntiDebugMask_InstrumentStructural(INS ins, VOID*)
{
    const OPCODE op = INS_Opcode(ins);
    if (op == XED_ICLASS_CPUID && INS_IsValidForIpointAfter(ins))
    {
        INS_InsertCall(ins, IPOINT_BEFORE, AFUNPTR(OnCpuidBefore),
            IARG_FAST_ANALYSIS_CALL,
            IARG_THREAD_ID,
            IARG_REG_VALUE, REG_GAX,
            IARG_END);
        INS_InsertCall(ins, IPOINT_AFTER, AFUNPTR(OnCpuidAfter),
            IARG_THREAD_ID,
            IARG_CONTEXT,
            IARG_INST_PTR,
            IARG_END);
        return;
    }
    if (op == XED_ICLASS_RDMSR && INS_IsValidForIpointAfter(ins))
    {
        INS_InsertCall(ins, IPOINT_BEFORE, AFUNPTR(OnRdmsrBefore),
            IARG_FAST_ANALYSIS_CALL,
            IARG_THREAD_ID,
            IARG_REG_VALUE, REG_GCX,
            IARG_END);
        INS_InsertCall(ins, IPOINT_AFTER, AFUNPTR(OnRdmsrAfter),
            IARG_THREAD_ID,
            IARG_CONTEXT,
            IARG_INST_PTR,
            IARG_END);
        return;
    }

    // L9: Direct KUSER_SHARED_DATA (0x7FFE0000) reads in target-origin code only.
    const ADDRINT insAddr = INS_Address(ins);
    if (!CallerAttribution_IsTargetOrigin(CallerAttribution_ClassifyAddress(insAddr)))
        return;

    const UINT32 opCount = INS_OperandCount(ins);
    for (UINT32 i = 0; i < opCount; ++i)
    {
        if (INS_OperandIsMemory(ins, i) && INS_OperandRead(ins, i))
        {
            const uint64_t disp = static_cast<uint64_t>(
                static_cast<ADDRINT>(INS_OperandMemoryDisplacement(ins, i)));
            if (disp == 0x7FFE02D4ULL)
            {
                if (INS_IsValidForIpointAfter(ins) && opCount > 0 && INS_OperandIsReg(ins, 0))
                {
                    const REG dstReg = INS_OperandReg(ins, 0);
                    if (REG_valid(dstReg) && REG_is_gr(dstReg))
                    {
                        INS_InsertCall(ins, IPOINT_AFTER, AFUNPTR(OnKuserKdDebuggerReadAfter),
                            IARG_CONTEXT,
                            IARG_UINT32, static_cast<UINT32>(dstReg),
                            IARG_INST_PTR,
                            IARG_END);
                        return;
                    }
                }
                INS_InsertCall(ins, IPOINT_BEFORE, AFUNPTR(OnKuserDirectReadObserved),
                    IARG_INST_PTR, IARG_UINT32, 1U, IARG_END);
                return;
            }
            if (disp == 0x7FFE0008ULL || disp == 0x7FFE0014ULL
                || disp == 0x7FFE0320ULL || disp == 0x7FFE0324ULL)
            {
                INS_InsertCall(ins, IPOINT_BEFORE, AFUNPTR(OnKuserDirectReadObserved),
                    IARG_INST_PTR, IARG_UINT32, 2U, IARG_END);
                return;
            }
        }
        else if (INS_OperandIsImmediate(ins, i))
        {
            const uint64_t imm = static_cast<uint64_t>(INS_OperandImmediate(ins, i));
            if (imm == 0x7FFE02D4ULL)
            {
                INS_InsertCall(ins, IPOINT_BEFORE, AFUNPTR(OnKuserDirectReadObserved),
                    IARG_INST_PTR, IARG_UINT32, 1U, IARG_END);
                return;
            }
            if (imm == 0x7FFE0008ULL || imm == 0x7FFE0014ULL || imm == 0x7FFE0320ULL)
            {
                INS_InsertCall(ins, IPOINT_BEFORE, AFUNPTR(OnKuserDirectReadObserved),
                    IARG_INST_PTR, IARG_UINT32, 2U, IARG_END);
                return;
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Lifecycle callbacks
// -----------------------------------------------------------------------------

static VOID AntiDebugMask_ApplicationStart(VOID*)
{
    if (!g_adEnableStructural)
        return;
    SanitizePeb(TomwareCurrentPeb());
    TomwareLogInfo("[AntiDebugMask] ApplicationStart: PEB and ProcessHeap debug flags sanitized.");
}

static VOID AntiDebugMask_SimulateDebug_ApplicationStart(VOID*)
{
    SimulateDebugPeb(TomwareCurrentPeb());
    TomwareLogInfo("[AntiDebugMask] ApplicationStart: simulated debug indicators set in PEB.");
}

VOID AntiDebugMask_OnMainExecutable()
{
    if (!g_adEnableStructural)
        return;
    SanitizePeb(TomwareCurrentPeb());
    TomwareLogInfo("[AntiDebugMask] Main executable PEB sanitized on load.");
}

VOID AntiDebugMask_Init(bool enableStructural, bool enableTemporal)
{
    g_adEnableStructural = enableStructural;
    g_adEnableTemporal = enableTemporal;

    ModuleCounters_AntiDebug_OnInit();

    if (g_adEnableStructural)
    {
        PIN_AddApplicationStartFunction(AntiDebugMask_ApplicationStart, 0);
        IMG_AddInstrumentFunction(AntiDebugMask_ImageLoad, 0);
        INS_AddInstrumentFunction(AntiDebugMask_InstrumentStructural, 0);

        SyscallDispatcher_Register(
            SYSCALL_NT_QUERY_INFORMATION_PROCESS, nullptr, OnNtQueryInformationProcessExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_SET_INFORMATION_THREAD, OnNtSetInformationThreadEntry, OnNtSetInformationThreadExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_QUERY_SYSTEM_INFORMATION, nullptr, OnNtQuerySystemInformationExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_GET_CONTEXT_THREAD, nullptr, OnNtGetContextThreadExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_QUERY_OBJECT, nullptr, OnNtQueryObjectExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_CLOSE, nullptr, OnNtCloseExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_SET_CONTEXT_THREAD, OnNtSetContextThreadEntry, OnNtSetContextThreadExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_CREATE_THREAD_EX, OnNtCreateThreadExEntry, OnNtCreateThreadExExit);
    }

    if (g_adEnableTemporal)
    {
        if (g_fpuIpKey == INVALID_TLS_KEY)
            g_fpuIpKey = PIN_CreateThreadDataKey(nullptr);
        if (g_fpuEnvEaKey == INVALID_TLS_KEY)
            g_fpuEnvEaKey = PIN_CreateThreadDataKey(nullptr);
        INS_AddInstrumentFunction(AntiDebugMask_InstrumentTemporal, 0);
    }
}

VOID AntiDebugMask_SimulateDebug_Init()
{
    PIN_AddApplicationStartFunction(AntiDebugMask_SimulateDebug_ApplicationStart, 0);
}
