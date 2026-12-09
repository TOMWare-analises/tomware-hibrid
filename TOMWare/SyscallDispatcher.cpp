#include "SyscallDispatcher.h"
#include "CallerAttribution.h"
#include "DbiArtifactRegistry.h"
#include "ModuleCounters.h"
#include "TomwareLog.h"
#include "utils.h"

#include <cstring>
#include <string>
#include <vector>

struct SyscallHandlerPair
{
    TomwareSyscallEntryCb onEntry;
    TomwareSyscallExitCb onExit;
};

struct SyscallDescriptor
{
    TomwareSyscallId id;
    const char* name;
    uint8_t argCount;
};

static const SyscallDescriptor g_descriptors[] = {
    { SYSCALL_NT_QUERY_INFORMATION_PROCESS, "NtQueryInformationProcess", 5 },
    { SYSCALL_NT_SET_INFORMATION_THREAD,    "NtSetInformationThread",    4 },
    { SYSCALL_NT_QUERY_SYSTEM_INFORMATION,  "NtQuerySystemInformation",  4 },
    { SYSCALL_NT_QUERY_VIRTUAL_MEMORY,      "NtQueryVirtualMemory",      6 },
    { SYSCALL_NT_PROTECT_VIRTUAL_MEMORY,    "NtProtectVirtualMemory",    5 },
    { SYSCALL_NT_ALLOCATE_VIRTUAL_MEMORY,   "NtAllocateVirtualMemory",   6 },
    { SYSCALL_NT_FREE_VIRTUAL_MEMORY,       "NtFreeVirtualMemory",       4 },
    { SYSCALL_NT_OPEN_PROCESS,              "NtOpenProcess",             4 },
    { SYSCALL_NT_OPEN_EVENT,                "NtOpenEvent",               3 },
    { SYSCALL_NT_OPEN_MUTANT,               "NtOpenMutant",              3 },
    { SYSCALL_NT_OPEN_SECTION,              "NtOpenSection",             3 },
    { SYSCALL_NT_QUERY_OBJECT,              "NtQueryObject",             5 },
    { SYSCALL_NT_GET_CONTEXT_THREAD,        "NtGetContextThread",        2 },
    { SYSCALL_NT_SET_CONTEXT_THREAD,        "NtSetContextThread",        2 },
    { SYSCALL_NT_CREATE_THREAD_EX,          "NtCreateThreadEx",          11 },
    { SYSCALL_NT_DELAY_EXECUTION,           "NtDelayExecution",          2 },
    { SYSCALL_NT_QUERY_SYSTEM_TIME,         "NtQuerySystemTime",         1 },
    { SYSCALL_NT_QUERY_PERFORMANCE_COUNTER, "NtQueryPerformanceCounter", 2 },
    { SYSCALL_NT_CLOSE,                     "NtClose",                   1 },
    { SYSCALL_NT_OPEN_KEY,                  "NtOpenKey",                 3 },
    { SYSCALL_NT_OPEN_KEY_EX,               "NtOpenKeyEx",               4 },
    { SYSCALL_NT_QUERY_VALUE_KEY,           "NtQueryValueKey",           6 },
    { SYSCALL_NT_CREATE_FILE,               "NtCreateFile",              11 },
    { SYSCALL_NT_QUERY_ATTRIBUTES_FILE,     "NtQueryAttributesFile",     2 },
    { SYSCALL_NT_QUERY_FULL_ATTRIBUTES_FILE,"NtQueryFullAttributesFile", 2 }
};

static bool g_initialized = false;
static bool g_ssnsResolved = false;
static TLS_KEY g_tlsKey = INVALID_TLS_KEY;
static PIN_LOCK g_dispatchLock;

static int32_t g_idToSsn[SYSCALL_COUNT];
static uint8_t g_idToArgCount[SYSCALL_COUNT];
static std::vector<SyscallHandlerPair> g_handlers[SYSCALL_COUNT];

// Extract the syscall service number (SSN) from an ntdll stub without modifying memory.
static bool ExtractSsnFromStub(ADDRINT funcAddr, int32_t* outSsn)
{
    if (funcAddr == 0 || !outSsn)
        return false;

    uint8_t code[32];
    std::memset(code, 0, sizeof(code));
    if (PIN_SafeCopy(code, reinterpret_cast<const void*>(funcAddr), sizeof(code)) < 8)
        return false;

#if defined(TARGET_IA32E) || defined(_WIN64)
    // Standard x64 Windows ntdll stub:
    //   4C 8B D1           mov r10, rcx
    //   B8 <imm32>         mov eax, SSN
    if (code[0] == 0x4C && code[1] == 0x8B && code[2] == 0xD1 && code[3] == 0xB8)
    {
        uint32_t ssn = 0;
        std::memcpy(&ssn, &code[4], sizeof(ssn));
        if (ssn < 0x4000)
        {
            *outSsn = static_cast<int32_t>(ssn);
            return true;
        }
    }

    // Fallback scan within the first 24 bytes for mov eax, imm32 followed by syscall/test.
    for (size_t i = 0; i + 5 <= 24; ++i)
    {
        if (code[i] == 0xB8)
        {
            uint32_t ssn = 0;
            std::memcpy(&ssn, &code[i + 1], sizeof(ssn));
            if (ssn < 0x4000)
            {
                *outSsn = static_cast<int32_t>(ssn);
                return true;
            }
        }
    }
#else
    // Standard x86 Windows ntdll stub:
    //   B8 <imm32>         mov eax, SSN
    if (code[0] == 0xB8)
    {
        uint32_t ssn = 0;
        std::memcpy(&ssn, &code[1], sizeof(ssn));
        if (ssn < 0x4000)
        {
            *outSsn = static_cast<int32_t>(ssn);
            return true;
        }
    }
#endif
    return false;
}

static void ResolveSsnsFromNtdllHandle()
{
    WindowsAPI::HMODULE hNtdll = WindowsAPI::GetModuleHandleA("ntdll.dll");
    if (!hNtdll)
        return;

    int resolved = 0;
    for (const auto& desc : g_descriptors)
    {
        if (g_idToSsn[desc.id] >= 0)
            continue;
        WindowsAPI::FARPROC proc = WindowsAPI::GetProcAddress(hNtdll, desc.name);
        if (!proc)
            continue;
        int32_t ssn = -1;
        if (ExtractSsnFromStub(reinterpret_cast<ADDRINT>(proc), &ssn))
        {
            g_idToSsn[desc.id] = ssn;
            ++resolved;
        }
    }

    if (resolved > 0)
    {
        g_ssnsResolved = true;
        TomwareLogInfo("[SyscallDispatcher] Dynamically resolved " + std::to_string(resolved) + " ntdll SSNs.");
    }
}

static TomwareSyscallId LookupSyscallId(ADDRINT sysnum)
{
    const int32_t target = static_cast<int32_t>(sysnum & 0xFFFF);
    for (int i = 1; i < SYSCALL_COUNT; ++i)
    {
        if (g_idToSsn[i] >= 0 && g_idToSsn[i] == target)
            return static_cast<TomwareSyscallId>(i);
    }
    return SYSCALL_UNKNOWN;
}

static SyscallCallState* GetOrCreateThreadState(THREADID tid)
{
    if (g_tlsKey == INVALID_TLS_KEY)
        return nullptr;
    SyscallCallState* st = static_cast<SyscallCallState*>(PIN_GetThreadData(g_tlsKey, tid));
    if (!st)
    {
        st = new SyscallCallState();
        std::memset(st, 0, sizeof(SyscallCallState));
        PIN_SetThreadData(g_tlsKey, st, tid);
    }
    return st;
}

static VOID OnThreadStart(THREADID tid, CONTEXT*, INT32, VOID*)
{
    GetOrCreateThreadState(tid);
}

static VOID OnThreadFini(THREADID tid, const CONTEXT*, INT32, VOID*)
{
    if (g_tlsKey == INVALID_TLS_KEY)
        return;
    SyscallCallState* st = static_cast<SyscallCallState*>(PIN_GetThreadData(g_tlsKey, tid));
    if (st)
    {
        delete st;
        PIN_SetThreadData(g_tlsKey, nullptr, tid);
    }
}

static VOID OnSyscallEntry(THREADID tid, CONTEXT* ctxt, SYSCALL_STANDARD std, VOID*)
{
    if (!g_ssnsResolved)
        return;

    const ADDRINT sysnum = PIN_GetSyscallNumber(ctxt, std);
    const TomwareSyscallId id = LookupSyscallId(sysnum);
    if (id == SYSCALL_UNKNOWN || g_handlers[id].empty())
        return;

    SyscallCallState* state = GetOrCreateThreadState(tid);
    if (!state)
        return;

    std::memset(state, 0, sizeof(SyscallCallState));
    state->active = true;
    state->id = id;
    state->sysnum = sysnum;
    const uint8_t argc = g_idToArgCount[id];
    for (uint8_t i = 0; i < argc && i < 6; ++i)
        state->args[i] = PIN_GetSyscallArgument(ctxt, std, i);

    const CallerInfo caller = CallerAttribution_ClassifySyscall(ctxt, sysnum);
    state->callerOrigin = caller.origin;
    state->isDirectSyscall = caller.isDirectSyscall;
    state->isIndirectSyscall = caller.isIndirectSyscall;
    if (caller.isDirectSyscall || caller.isIndirectSyscall)
        ModuleCounters_RecordDirectSyscall();

    const auto& list = g_handlers[id];
    for (size_t i = 0; i < list.size(); ++i)
    {
        if (list[i].onEntry)
            list[i].onEntry(tid, ctxt, std, state);
    }
}

static VOID OnSyscallExit(THREADID tid, CONTEXT* ctxt, SYSCALL_STANDARD std, VOID*)
{
    if (g_tlsKey == INVALID_TLS_KEY)
        return;

    SyscallCallState* state = static_cast<SyscallCallState*>(PIN_GetThreadData(g_tlsKey, tid));
    if (!state || !state->active)
        return;

    const TomwareSyscallId id = state->id;
    const ADDRINT retVal = PIN_GetSyscallReturn(ctxt, std);

    const auto& list = g_handlers[id];
    for (size_t i = 0; i < list.size(); ++i)
    {
        if (list[i].onExit)
            list[i].onExit(tid, ctxt, std, state, retVal);
    }

    if (state->overrideReturn)
    {
        PIN_SetContextReg(ctxt, REG_GAX, state->forcedReturnValue);
    }

#if defined(TARGET_IA32E) || defined(_WIN64)
    // Park & Park (2024) Alg. 9 (System Call): on native x64, SYSCALL stores the
    // return RIP in RCX. If DBI left RCX zeroed or pointing to a hidden DBI region,
    // restore RCX to the real post-syscall instruction pointer.
    const ADDRINT postRcx = PIN_GetContextReg(ctxt, REG_GCX);
    const ADDRINT nextRip = PIN_GetContextReg(ctxt, REG_INST_PTR);
    if (nextRip != 0 && (postRcx == 0 || DbiRegistry_IsHiddenAddress(postRcx)))
    {
        PIN_SetContextReg(ctxt, REG_GCX, nextRip);
    }
#endif

    state->active = false;
}

void SyscallDispatcher_Init()
{
    if (g_initialized)
        return;

    PIN_InitLock(&g_dispatchLock);
    for (int i = 0; i < SYSCALL_COUNT; ++i)
    {
        g_idToSsn[i] = -1;
        g_idToArgCount[i] = 0;
    }
    for (const auto& desc : g_descriptors)
        g_idToArgCount[desc.id] = desc.argCount;

    g_tlsKey = PIN_CreateThreadDataKey(nullptr);
    PIN_AddThreadStartFunction(OnThreadStart, nullptr);
    PIN_AddThreadFiniFunction(OnThreadFini, nullptr);
    PIN_AddSyscallEntryFunction(OnSyscallEntry, nullptr);
    PIN_AddSyscallExitFunction(OnSyscallExit, nullptr);

    ResolveSsnsFromNtdllHandle();
    g_initialized = true;
}

void SyscallDispatcher_OnImageLoad(IMG img)
{
    if (!g_initialized)
        SyscallDispatcher_Init();
    if (!IMG_Valid(img))
        return;

    const std::string low = DbiRegistry_ToLowerA(IMG_Name(img).c_str());
    if (low.find("ntdll.dll") == std::string::npos)
        return;

    int resolved = 0;
    for (const auto& desc : g_descriptors)
    {
        if (g_idToSsn[desc.id] >= 0)
            continue;
        RTN rtn = RTN_FindByName(img, desc.name);
        if (!RTN_Valid(rtn))
            continue;
        int32_t ssn = -1;
        if (ExtractSsnFromStub(RTN_Address(rtn), &ssn))
        {
            g_idToSsn[desc.id] = ssn;
            ++resolved;
        }
    }

    if (resolved > 0)
    {
        g_ssnsResolved = true;
        TomwareLogInfo("[SyscallDispatcher] Resolved " + std::to_string(resolved) + " SSNs from ntdll image load.");
    }
}

void SyscallDispatcher_Register(
    TomwareSyscallId id,
    TomwareSyscallEntryCb entryCb,
    TomwareSyscallExitCb exitCb)
{
    if (id <= SYSCALL_UNKNOWN || id >= SYSCALL_COUNT)
        return;
    if (!g_initialized)
        SyscallDispatcher_Init();

    PIN_GetLock(&g_dispatchLock, 1);
    SyscallHandlerPair pair;
    pair.onEntry = entryCb;
    pair.onExit = exitCb;
    g_handlers[id].push_back(pair);
    PIN_ReleaseLock(&g_dispatchLock);
}

bool SyscallDispatcher_HasSsn(TomwareSyscallId id)
{
    if (id <= SYSCALL_UNKNOWN || id >= SYSCALL_COUNT)
        return false;
    return g_idToSsn[id] >= 0;
}
