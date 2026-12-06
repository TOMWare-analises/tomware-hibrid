#include "Instrumentation.h"
#include "CallerAttribution.h"
#include "DbiArtifactRegistry.h"
#include "SyscallDispatcher.h"
#include "SanitizePinEnvVars.h"
#include "SkewMask.h"
#include "AntiDebugMask.h"
#include "ProcessEnumMask.h"
#include "InstMemcmpMask.h"
#include "TomwareLog.h"
#include "ModuleCounters.h"

#include <map>
#include <sstream>

PIN_LOCK lock;
static PIN_LOCK g_excLock;

std::map<std::string, RTNFunction> strategyMap;

KNOB<BOOL> KnobDefendAll(KNOB_MODE_WRITEONCE, "pintool", "da", "0",
    "Enable all modules (Transp-Structural + Transp-Temporal + Overhead)");
KNOB<BOOL> KnobModTranspStructural(KNOB_MODE_WRITEONCE, "pintool", "ms", "0",
    "Module 1 — Transp-Structural (11 structural transparency leaves)");
KNOB<BOOL> KnobModTranspTemporal(KNOB_MODE_WRITEONCE, "pintool", "mt", "0",
    "Module 2 — Transp-Temporal (4 temporal transparency leaves)");
KNOB<BOOL> KnobModOverhead(KNOB_MODE_WRITEONCE, "pintool", "mo", "0",
    "Module 3 — Overhead (4 timing/compilation/CPU/loading overhead leaves)");
KNOB<BOOL> KnobMemoryDefend(KNOB_MODE_WRITEONCE, "pintool", "dm", "0",
    "Enable InstMemcmpMask (memory/pattern scan & code-cache virtualization)");
KNOB<BOOL> KnobEnvsDefend(KNOB_MODE_WRITEONCE, "pintool", "de", "0",
    "Enable SanitizePinEnvVars (PEB environment compaction & command-line sanitization)");
KNOB<BOOL> KnobOverheadDefend(KNOB_MODE_WRITEONCE, "pintool", "do", "0",
    "Enable SkewMask (monotonic virtual clock, RDTSC/JIT/load/CPU/RAM compensation)");
KNOB<BOOL> KnobDebugDefend(KNOB_MODE_WRITEONCE, "pintool", "dd", "0",
    "Enable AntiDebugMask (PEB/Heap, anti-debug syscalls, TLS & exception traps)");
KNOB<BOOL> KnobProcessEnumDefend(KNOB_MODE_WRITEONCE, "pintool", "dp", "0",
    "Enable ProcessEnumMask (parent PID spoof, process/module/handle/IPC hiding)");
KNOB<std::string> KnobSignatureFile(KNOB_MODE_WRITEONCE, "pintool", "sf", "config/signatures.txt",
    "Path to additional memory signatures for InstMemcmpMask");
KNOB<BOOL> KnobSimulateOverhead(KNOB_MODE_WRITEONCE, "pintool", "go", "0",
    "Artificial overhead generator (controlled demos only; pair with -do)");
KNOB<BOOL> KnobSimulateDebug(KNOB_MODE_WRITEONCE, "pintool", "gdb", "0",
    "Simulate PEB anti-debug flags (paired baseline demos; pair with -dd)");
KNOB<BOOL> KnobQuiet(KNOB_MODE_WRITEONCE, "pintool", "q", "0",
    "Quiet mode (suppress informational countermeasure logs)");
KNOB<UINT32> KnobMaxExceptions(KNOB_MODE_WRITEONCE, "pintool", "me", "0",
    "Maximum internal exceptions before aborting (0 = unlimited)");
KNOB<BOOL> KnobModuleCounters(KNOB_MODE_WRITEONCE, "pintool", "mc", "0",
    "Enable in-memory taxonomy telemetry counters (schema v2)");
KNOB<std::string> KnobModuleCountersFile(KNOB_MODE_WRITEONCE, "pintool", "mcf", "module_events.json",
    "Output JSON file for taxonomy telemetry counters");

static volatile WindowsAPI::LONG g_exceptionCount = 0;

struct ThreadFaultState
{
    ADDRINT lastFaultIp;
    UINT64 sameFaultCount;
};
static std::map<THREADID, ThreadFaultState> g_threadFaults;

BOOL memoryDefend = false;
BOOL envsDefend = false;
BOOL overheadDefend = false;
BOOL debugDefend = false;
BOOL processEnumDefend = false;
BOOL simulateOverhead = false;

// Strict taxonomy-orthogonal module flags (Refinement #1):
//   -ms (Transp-Structural): 11 structural leaves ONLY
//       (includes Anti-VM CPUID INS + registry/file/SMBIOS scrub)
//   -mt (Transp-Temporal):    4 temporal leaves ONLY
//       (INT2D/ICEBP/FPU IP, handle-count, PAGE_GUARD, RAM/CPU floors)
//   -mo (Overhead):           4 overhead leaves ONLY
// Legacy flags (-dd/-de/-dp/-dm/-do) retain full v1 paired-ablation semantics.
static bool g_adStructural = false;
static bool g_adTemporal = false;
static bool g_peStructural = false;
static bool g_peTemporal = false;
static bool g_memStructural = false;
static bool g_memTemporal = false;
static bool g_skewOverhead = false;
static bool g_skewTemporal = false;

void InitStrategies()
{
    if (g_memStructural || g_memTemporal)
    {
        InstMemcmpMask_Init(g_memStructural, g_memTemporal);
    }

    if (g_memStructural)
    {
        InstMemcmpMask_LoadSignatures(KnobSignatureFile.Value().c_str());

        // Memory-comparison & string-search routines routed through InstMemcmpMask
        static const char* kMemStrategies[] = {
            "memcmp",
            "_memcmp",
            "__acrt_memcmp",
            "bcmp",
            "memicmp",
            "_memicmp",
            "_memicmp_l",
            "memcmp_s",
            "wmemcmp",
            "wmemcmp_s",
            "RtlCompareMemory",
            "RtlEqualMemory",
            "strstr",
            "wcsstr",
            "strcmp",
            "_stricmp",
            "stricmp",
            "wcscmp",
            "_wcsicmp",
            "wcsicmp",
            "RtlCompareUnicodeString"
        };
        for (size_t i = 0; i < sizeof(kMemStrategies) / sizeof(kMemStrategies[0]); ++i)
        {
            strategyMap[kMemStrategies[i]] = &InstMemcmpMask::InstrumentFunction;
        }
    }
}

VOID InstrumentFunctions(IMG img, VOID*)
{
    // Core layers always observe image loads first (hidden-region tracking + attribution + ntdll SSNs).
    DbiRegistry_OnImageLoad(img);
    CallerAttribution_OnImageLoad(img);
    SyscallDispatcher_OnImageLoad(img);

    if (IMG_IsMainExecutable(img))
    {
        if (g_adStructural)
            AntiDebugMask_OnMainExecutable();
    }

    if (strategyMap.empty())
        return;

    for (SYM sym = IMG_RegsymHead(img); SYM_Valid(sym); sym = SYM_Next(sym))
    {
        RTN rtn = RTN_FindByAddress(IMG_LowAddress(img) + SYM_Value(sym));
        if (!RTN_Valid(rtn))
            continue;

        const std::string funcName = RTN_Name(rtn);
        const auto it = strategyMap.find(funcName);
        if (it != strategyMap.end())
        {
            RTNFunction func = it->second;
            func(rtn, 0);
        }
    }
}

// Guard against infinite fault loops: if the same instruction faults repeatedly
// on the same thread (EHR_HANDLED retries the faulting IP), abort safely after
// a hard per-thread cap.
static const UINT64 TOMWARE_SAME_FAULT_LIMIT = 64;

EXCEPT_HANDLING_RESULT ExceptionHandler(
    THREADID tid, EXCEPTION_INFO* pExceptInfo, PHYSICAL_CONTEXT*, VOID*)
{
    const WindowsAPI::LONG count = WindowsAPI::InterlockedIncrement(&g_exceptionCount);
    const ADDRINT faultIp = PIN_GetExceptionAddress(pExceptInfo);

    UINT64 sameCount = 0;
    PIN_GetLock(&g_excLock, tid + 1);
    ThreadFaultState& st = g_threadFaults[tid];
    if (st.lastFaultIp == faultIp)
    {
        st.sameFaultCount++;
    }
    else
    {
        st.lastFaultIp = faultIp;
        st.sameFaultCount = 1;
    }
    sameCount = st.sameFaultCount;
    PIN_ReleaseLock(&g_excLock);

    ModuleCounters_Taxonomy_Record(TAX_UNSUPPORTED_BEHAVIORS, sameCount <= TOMWARE_SAME_FAULT_LIMIT);

    if (sameCount <= TOMWARE_SAME_FAULT_LIMIT)
    {
        std::ostringstream oss;
        oss << "[TOMWare] Exception on thread " << tid << " (#" << count << "): "
            << PIN_ExceptionToString(pExceptInfo);
        TomwareLogErr(oss.str());
    }

    if (sameCount > TOMWARE_SAME_FAULT_LIMIT)
    {
        TomwareLogErr("[TOMWare] Repeated fault at the same instruction; aborting to prevent infinite loop.");
        exit(2);
    }

    const UINT32 limit = KnobMaxExceptions.Value();
    if (limit > 0 && static_cast<UINT32>(count) >= limit)
    {
        TomwareLogErr("[TOMWare] Exception limit reached (" + std::to_string(limit) + "), terminating.");
        exit(1);
    }

    return EXCEPT_HANDLING_RESULT::EHR_HANDLED;
}

static VOID InstOverheadGen(THREADID, CONTEXT*)
{
    volatile int sink = 0;
    for (int i = 0; i < 10000; ++i)
        sink += i;
    (void)sink;
}

VOID SimulateOverhead(INS ins, VOID*)
{
    INS_InsertCall(ins, IPOINT_BEFORE, AFUNPTR(InstOverheadGen),
        IARG_THREAD_ID, IARG_CONST_CONTEXT, IARG_END);
}

static VOID OnCoreApplicationStart(VOID*)
{
    // Capture Pin PID, spoof parent PID, Pin/Code-Cache memory regions,
    // and baseline handle/RAM deltas before target code executes.
    DbiRegistry_CaptureBaselines();
}

int InitInstrumentation()
{
    TomwareSetQuietMode(KnobQuiet);

    if (KnobDefendAll)
    {
        g_adStructural = true;  g_adTemporal = true;
        envsDefend = true;
        g_peStructural = true;  g_peTemporal = true;
        g_memStructural = true; g_memTemporal = true;
        g_skewOverhead = true;  g_skewTemporal = true;
    }
    // Module 1 — Transp-Structural (-ms): strictly the 11 structural leaves
    if (KnobModTranspStructural)
    {
        g_adStructural = true;
        envsDefend = true;
        g_peStructural = true;
        g_memStructural = true;
    }
    // Module 2 — Transp-Temporal (-mt): strictly the 4 temporal leaves
    // (Unsupported Behaviors, Maximum Handles, Memory Page Guard, RAM Usage)
    if (KnobModTranspTemporal)
    {
        g_adTemporal = true;
        g_peTemporal = true;
        g_memTemporal = true;
        g_skewTemporal = true;
    }
    // Module 3 — Overhead (-mo): strictly the 4 overhead leaves
    // (Compiling Time, CPU Time, Execution Time, Loading Time)
    if (KnobModOverhead)
    {
        g_skewOverhead = true;
    }

    // Legacy v1 paired-ablation flags (backward-compatible)
    if (KnobMemoryDefend)      { g_memStructural = true; g_memTemporal = true; }
    if (KnobEnvsDefend)        { envsDefend = true; }
    if (KnobOverheadDefend)    { g_skewOverhead = true;  g_skewTemporal = true; }
    if (KnobDebugDefend)       { g_adStructural = true;  g_adTemporal = true; }
    if (KnobProcessEnumDefend) { g_peStructural = true;  g_peTemporal = true; }
    if (KnobSimulateOverhead)  { simulateOverhead = true; }

    memoryDefend      = (g_memStructural || g_memTemporal);
    overheadDefend    = (g_skewOverhead  || g_skewTemporal);
    debugDefend       = (g_adStructural  || g_adTemporal);
    processEnumDefend = (g_peStructural  || g_peTemporal);

    const BOOL simulateDebug = KnobSimulateDebug.Value();

    PIN_InitLock(&lock);
    PIN_InitLock(&g_excLock);
    PIN_InitSymbols();

    // Core shared layers initialized before countermeasures
    DbiRegistry_Init();
    CallerAttribution_Init();
    SyscallDispatcher_Init();
    ModuleCounters_Init();

    PIN_AddApplicationStartFunction(OnCoreApplicationStart, 0);
    IMG_AddInstrumentFunction(InstrumentFunctions, 0);
    PIN_AddInternalExceptionHandler(ExceptionHandler, NULL);

    if (envsDefend)
        SanitizePinEnvVars_Init();

    InitStrategies();

    if (overheadDefend)
        SkewMask_Init(g_skewOverhead, g_skewTemporal);

    // Matched AntiDebug protocol (-gdb -dd): simulate PEB indicators first,
    // then sanitize so the final state reflects -dd under the same -gdb stimulus.
    if (simulateDebug)
        AntiDebugMask_SimulateDebug_Init();

    if (debugDefend)
        AntiDebugMask_Init(g_adStructural, g_adTemporal);

    if (processEnumDefend)
        ProcessEnumMask_Init(g_peStructural, g_peTemporal);

    if (simulateOverhead)
        INS_AddInstrumentFunction(SimulateOverhead, 0);

    PIN_StartProgram();
    return 0;
}
