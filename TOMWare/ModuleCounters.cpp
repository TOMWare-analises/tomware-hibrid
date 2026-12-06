#include "ModuleCounters.h"
#include "TomwareLog.h"

#include <cstring>
#include <fstream>
#include <sstream>

extern KNOB<BOOL> KnobModuleCounters;
extern KNOB<std::string> KnobModuleCountersFile;

static volatile bool g_enabled = false;
static PIN_LOCK g_lock;

struct LeafCounter
{
    uint64_t intercepted;
    uint64_t mitigated;
    uint64_t system_calls;
    uint64_t target_calls;
    uint64_t direct_syscalls;
};

struct CountersState
{
    // AntiDebug (-dd)
    INT32 ad_initializations;
    INT32 ad_sanitizations;
    INT32 ad_being_debugged_before;
    INT32 ad_being_debugged_after;
    UINT32 ad_ntglobalflag_before;
    UINT32 ad_ntglobalflag_after;
    INT32 ad_access_faults;
    uint64_t ad_syscalls_masked;
    uint64_t ad_traps_neutralized;

    // ProcessEnum (-dp)
    uint64_t pe_calls_intercepted;
    uint64_t pe_processes_examined;
    uint64_t pe_processes_filtered;
    uint64_t pe_modules_examined;
    uint64_t pe_modules_filtered;
    uint64_t pe_unmodified_calls;
    uint64_t pe_parent_spoofed;
    uint64_t pe_handles_filtered;
    uint64_t pe_events_filtered;
    uint64_t pe_handle_count_adjusted;

    // SanitizePinEnvVars (-de)
    uint64_t env_entries_examined;
    uint64_t env_pin_entries_found;
    uint64_t env_entries_sanitized;
    uint64_t env_access_faults;
    uint64_t env_cmdline_sanitized;

    // InstMemcmpMask (-dm)
    uint64_t mc_comparisons_intercepted;
    uint64_t mc_signatures_matched;
    uint64_t mc_responses_modified;
    uint64_t mc_forwarded_to_original;
    uint64_t mem_virtual_query_masked;
    uint64_t mem_page_guard_preserved;

    // SkewMask (-do)
    uint64_t sk_sleep_calls_intercepted;
    uint64_t sk_time_queries_intercepted;
    double sk_requested_delay_ms_total;
    double sk_observed_delay_ms_total;
    INT64 sk_accumulated_skew_ticks;
    uint64_t sk_corrections_applied;
    uint64_t sk_regressions_detected;
    uint64_t sk_rdtsc_virtualized;
    INT64 sk_jit_compile_ticks_total;
    INT64 sk_image_load_ticks_total;
    uint64_t sk_cpu_time_compensated;
    uint64_t sk_ram_compensated;
    double sk_jit_ns_per_ins;
    double sk_qpc_freq_hz;
    UINT64 sk_traces_compiled;
    UINT64 sk_jit_calibration_samples;

    // 19-leaf Taxonomy telemetry
    LeafCounter leaves[TAX_LEAF_COUNT];
    uint64_t total_direct_syscalls;
};

static CountersState g_state;

static const char* g_leafNames[TAX_LEAF_COUNT] = {
    "cache_signature",
    "code_patterns",
    "command_line_arguments",
    "dbi_fingerprints",
    "debug_flag",
    "environment_variables",
    "event_handles",
    "parent_process",
    "process_handles",
    "system_library_hooks",
    "thread_local_storage",
    "unsupported_behaviors",
    "maximum_handles",
    "memory_page_guard",
    "ram_usage",
    "compiling_time",
    "cpu_time",
    "execution_time",
    "loading_time"
};

static VOID ModuleCounters_Fini(INT32, VOID*)
{
    if (!g_enabled) return;
    ModuleCounters_DumpJson();
}

static VOID ModuleCounters_PrepareFini(VOID*)
{
    if (!g_enabled) return;
    ModuleCounters_DumpJson();
}

static VOID ModuleCounters_OnAppStart(VOID*)
{
    if (!g_enabled) return;
    ModuleCounters_DumpJson();
}

void ModuleCounters_Init()
{
    std::memset(&g_state, 0, sizeof(g_state));
    g_state.ad_being_debugged_before = -1;
    g_state.ad_being_debugged_after = -1;

    if (KnobModuleCounters.Value())
    {
        g_enabled = true;
        PIN_InitLock(&g_lock);
        PIN_AddFiniFunction(ModuleCounters_Fini, 0);
        PIN_AddPrepareForFiniFunction(ModuleCounters_PrepareFini, 0);
        PIN_AddApplicationStartFunction(ModuleCounters_OnAppStart, 0);
    }
}

bool ModuleCounters_IsEnabled()
{
    return g_enabled;
}

void ModuleCounters_Taxonomy_Record(TaxonomyLeaf leaf, bool mitigated)
{
    if (!g_enabled || leaf < 0 || leaf >= TAX_LEAF_COUNT) return;
    PIN_GetLock(&g_lock, 1);
    g_state.leaves[leaf].intercepted++;
    if (mitigated)
        g_state.leaves[leaf].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Taxonomy_RecordWithOrigin(
    TaxonomyLeaf leaf, bool isTargetOrigin, bool isDirectSyscall, bool mitigated)
{
    if (!g_enabled || leaf < 0 || leaf >= TAX_LEAF_COUNT) return;
    PIN_GetLock(&g_lock, 1);
    g_state.leaves[leaf].intercepted++;
    if (isTargetOrigin)
        g_state.leaves[leaf].target_calls++;
    else
        g_state.leaves[leaf].system_calls++;
    if (isDirectSyscall)
        g_state.leaves[leaf].direct_syscalls++;
    if (mitigated)
        g_state.leaves[leaf].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_RecordDirectSyscall()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.total_direct_syscalls++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_AntiDebug_OnInit()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.ad_initializations++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_AntiDebug_OnSanitize(int bdBefore, int bdAfter, unsigned long ntgBefore, unsigned long ntgAfter, bool fault)
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.ad_sanitizations++;
    g_state.ad_being_debugged_before = bdBefore;
    g_state.ad_being_debugged_after = bdAfter;
    g_state.ad_ntglobalflag_before = ntgBefore;
    g_state.ad_ntglobalflag_after = ntgAfter;
    if (fault) g_state.ad_access_faults++;
    g_state.leaves[TAX_DEBUG_FLAG].intercepted++;
    if (!fault) g_state.leaves[TAX_DEBUG_FLAG].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_AntiDebug_OnSyscallMasked()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.ad_syscalls_masked++;
    g_state.leaves[TAX_DEBUG_FLAG].intercepted++;
    g_state.leaves[TAX_DEBUG_FLAG].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_AntiDebug_OnTrapNeutralized()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.ad_traps_neutralized++;
    g_state.leaves[TAX_UNSUPPORTED_BEHAVIORS].intercepted++;
    g_state.leaves[TAX_UNSUPPORTED_BEHAVIORS].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_ProcessEnum_OnCall()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.pe_calls_intercepted++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_ProcessEnum_OnProcessExamined(bool filtered)
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.pe_processes_examined++;
    if (filtered)
    {
        g_state.pe_processes_filtered++;
        g_state.leaves[TAX_PROCESS_HANDLES].intercepted++;
        g_state.leaves[TAX_PROCESS_HANDLES].mitigated++;
        g_state.leaves[TAX_DBI_FINGERPRINTS].intercepted++;
        g_state.leaves[TAX_DBI_FINGERPRINTS].mitigated++;
    }
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_ProcessEnum_OnModuleExamined(bool filtered)
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.pe_modules_examined++;
    if (filtered)
    {
        g_state.pe_modules_filtered++;
        g_state.leaves[TAX_DBI_FINGERPRINTS].intercepted++;
        g_state.leaves[TAX_DBI_FINGERPRINTS].mitigated++;
    }
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_ProcessEnum_OnUnmodified()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.pe_unmodified_calls++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_ProcessEnum_OnParentSpoofed()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.pe_parent_spoofed++;
    g_state.leaves[TAX_PARENT_PROCESS].intercepted++;
    g_state.leaves[TAX_PARENT_PROCESS].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_ProcessEnum_OnHandleFiltered()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.pe_handles_filtered++;
    g_state.leaves[TAX_PROCESS_HANDLES].intercepted++;
    g_state.leaves[TAX_PROCESS_HANDLES].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_ProcessEnum_OnEventFiltered()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.pe_events_filtered++;
    g_state.leaves[TAX_EVENT_HANDLES].intercepted++;
    g_state.leaves[TAX_EVENT_HANDLES].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_ProcessEnum_OnHandleCountAdjusted()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.pe_handle_count_adjusted++;
    g_state.leaves[TAX_MAXIMUM_HANDLES].intercepted++;
    g_state.leaves[TAX_MAXIMUM_HANDLES].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Env_OnExamined()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.env_entries_examined++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Env_OnPinFound()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.env_pin_entries_found++;
    g_state.leaves[TAX_ENVIRONMENT_VARIABLES].intercepted++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Env_OnSanitized()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.env_entries_sanitized++;
    g_state.leaves[TAX_ENVIRONMENT_VARIABLES].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Env_OnFault()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.env_access_faults++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Env_OnCmdLineSanitized()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.env_cmdline_sanitized++;
    g_state.leaves[TAX_COMMAND_LINE_ARGUMENTS].intercepted++;
    g_state.leaves[TAX_COMMAND_LINE_ARGUMENTS].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Memcmp_OnIntercept()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.mc_comparisons_intercepted++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Memcmp_OnSignatureMatched()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.mc_signatures_matched++;
    g_state.leaves[TAX_CODE_PATTERNS].intercepted++;
    g_state.leaves[TAX_DBI_FINGERPRINTS].intercepted++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Memcmp_OnModified()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.mc_responses_modified++;
    g_state.leaves[TAX_CODE_PATTERNS].mitigated++;
    g_state.leaves[TAX_DBI_FINGERPRINTS].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Memcmp_OnForwarded()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.mc_forwarded_to_original++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Mem_OnVirtualQueryMasked()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.mem_virtual_query_masked++;
    g_state.leaves[TAX_CACHE_SIGNATURE].intercepted++;
    g_state.leaves[TAX_CACHE_SIGNATURE].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Mem_OnPageGuardPreserved()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.mem_page_guard_preserved++;
    g_state.leaves[TAX_MEMORY_PAGE_GUARD].intercepted++;
    g_state.leaves[TAX_MEMORY_PAGE_GUARD].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Skew_OnSleep(double requestedMs, double observedMs)
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.sk_sleep_calls_intercepted++;
    g_state.sk_requested_delay_ms_total += requestedMs;
    g_state.sk_observed_delay_ms_total += observedMs;
    g_state.leaves[TAX_EXECUTION_TIME].intercepted++;
    g_state.leaves[TAX_EXECUTION_TIME].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Skew_OnTimeQuery(INT64 skewTicksApplied)
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.sk_time_queries_intercepted++;
    g_state.sk_corrections_applied++;
    g_state.sk_accumulated_skew_ticks = skewTicksApplied;
    g_state.leaves[TAX_EXECUTION_TIME].intercepted++;
    g_state.leaves[TAX_EXECUTION_TIME].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Skew_OnRegression()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.sk_regressions_detected++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Skew_OnRdtscVirtualized()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.sk_rdtsc_virtualized++;
    g_state.leaves[TAX_EXECUTION_TIME].intercepted++;
    g_state.leaves[TAX_EXECUTION_TIME].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Skew_OnJitCompileTicks(INT64 ticks)
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.sk_jit_compile_ticks_total += ticks;
    g_state.leaves[TAX_COMPILING_TIME].intercepted++;
    g_state.leaves[TAX_COMPILING_TIME].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Skew_OnImageLoadTicks(INT64 ticks)
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.sk_image_load_ticks_total += ticks;
    g_state.leaves[TAX_LOADING_TIME].intercepted++;
    g_state.leaves[TAX_LOADING_TIME].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Skew_OnCpuTimeCompensated()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.sk_cpu_time_compensated++;
    g_state.leaves[TAX_CPU_TIME].intercepted++;
    g_state.leaves[TAX_CPU_TIME].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Skew_OnRamCompensated()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.sk_ram_compensated++;
    g_state.leaves[TAX_RAM_USAGE].intercepted++;
    g_state.leaves[TAX_RAM_USAGE].mitigated++;
    PIN_ReleaseLock(&g_lock);
}

void ModuleCounters_Skew_SetJitCalibration(double nsPerIns, double qpcFreqHz, UINT64 tracesCompiled, UINT64 calibrationSamples)
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    g_state.sk_jit_ns_per_ins = nsPerIns;
    g_state.sk_qpc_freq_hz = qpcFreqHz;
    g_state.sk_traces_compiled = tracesCompiled;
    g_state.sk_jit_calibration_samples = calibrationSamples;
    PIN_ReleaseLock(&g_lock);
}

static void WriteLeafJson(std::ofstream& out, const CountersState& snap, TaxonomyLeaf leaf, bool comma)
{
    out << "      \"" << g_leafNames[leaf] << "\": { \"intercepted\": "
        << snap.leaves[leaf].intercepted
        << ", \"mitigated\": " << snap.leaves[leaf].mitigated
        << ", \"target_calls\": " << snap.leaves[leaf].target_calls
        << ", \"system_calls\": " << snap.leaves[leaf].system_calls
        << ", \"direct_syscalls\": " << snap.leaves[leaf].direct_syscalls
        << " }" << (comma ? ",\n" : "\n");
}

void ModuleCounters_DumpJson()
{
    if (!g_enabled) return;
    PIN_GetLock(&g_lock, 1);
    CountersState snap = g_state;
    std::string outPath = KnobModuleCountersFile.Value();
    PIN_ReleaseLock(&g_lock);

    std::ofstream out(outPath.c_str(), std::ios::trunc);
    if (!out.is_open()) return;

    out << "{\n";
    out << "  \"schema_version\": 2,\n";
    out << "  \"counters_enabled\": true,\n";
    out << "  \"antidebug\": {\n";
    out << "    \"initializations\": " << snap.ad_initializations << ",\n";
    out << "    \"sanitizations\": " << snap.ad_sanitizations << ",\n";
    out << "    \"being_debugged_before\": " << snap.ad_being_debugged_before << ",\n";
    out << "    \"being_debugged_after\": " << snap.ad_being_debugged_after << ",\n";
    out << "    \"ntglobalflag_before\": " << snap.ad_ntglobalflag_before << ",\n";
    out << "    \"ntglobalflag_after\": " << snap.ad_ntglobalflag_after << ",\n";
    out << "    \"access_faults\": " << snap.ad_access_faults << ",\n";
    out << "    \"syscalls_masked\": " << snap.ad_syscalls_masked << ",\n";
    out << "    \"traps_neutralized\": " << snap.ad_traps_neutralized << "\n";
    out << "  },\n";
    out << "  \"process_enum\": {\n";
    out << "    \"calls_intercepted\": " << snap.pe_calls_intercepted << ",\n";
    out << "    \"processes_examined\": " << snap.pe_processes_examined << ",\n";
    out << "    \"processes_filtered\": " << snap.pe_processes_filtered << ",\n";
    out << "    \"modules_examined\": " << snap.pe_modules_examined << ",\n";
    out << "    \"modules_filtered\": " << snap.pe_modules_filtered << ",\n";
    out << "    \"unmodified_calls\": " << snap.pe_unmodified_calls << ",\n";
    out << "    \"parent_spoofed\": " << snap.pe_parent_spoofed << ",\n";
    out << "    \"handles_filtered\": " << snap.pe_handles_filtered << ",\n";
    out << "    \"events_filtered\": " << snap.pe_events_filtered << ",\n";
    out << "    \"handle_count_adjusted\": " << snap.pe_handle_count_adjusted << "\n";
    out << "  },\n";
    out << "  \"sanitize_env\": {\n";
    out << "    \"entries_examined\": " << snap.env_entries_examined << ",\n";
    out << "    \"pin_entries_found\": " << snap.env_pin_entries_found << ",\n";
    out << "    \"entries_sanitized\": " << snap.env_entries_sanitized << ",\n";
    out << "    \"access_faults\": " << snap.env_access_faults << ",\n";
    out << "    \"cmdline_sanitized\": " << snap.env_cmdline_sanitized << "\n";
    out << "  },\n";
    out << "  \"memcmp_mask\": {\n";
    out << "    \"comparisons_intercepted\": " << snap.mc_comparisons_intercepted << ",\n";
    out << "    \"signatures_matched\": " << snap.mc_signatures_matched << ",\n";
    out << "    \"responses_modified\": " << snap.mc_responses_modified << ",\n";
    out << "    \"forwarded_to_original\": " << snap.mc_forwarded_to_original << ",\n";
    out << "    \"virtual_query_masked\": " << snap.mem_virtual_query_masked << ",\n";
    out << "    \"page_guard_preserved\": " << snap.mem_page_guard_preserved << "\n";
    out << "  },\n";
    out << "  \"skew_mask\": {\n";
    out << "    \"sleep_calls_intercepted\": " << snap.sk_sleep_calls_intercepted << ",\n";
    out << "    \"time_queries_intercepted\": " << snap.sk_time_queries_intercepted << ",\n";
    out << "    \"requested_delay_ms_total\": " << snap.sk_requested_delay_ms_total << ",\n";
    out << "    \"observed_delay_ms_total\": " << snap.sk_observed_delay_ms_total << ",\n";
    out << "    \"accumulated_skew_ticks\": " << snap.sk_accumulated_skew_ticks << ",\n";
    out << "    \"corrections_applied\": " << snap.sk_corrections_applied << ",\n";
    out << "    \"regressions_detected\": " << snap.sk_regressions_detected << ",\n";
    out << "    \"rdtsc_virtualized\": " << snap.sk_rdtsc_virtualized << ",\n";
    out << "    \"jit_compile_ticks_total\": " << snap.sk_jit_compile_ticks_total << ",\n";
    out << "    \"image_load_ticks_total\": " << snap.sk_image_load_ticks_total << ",\n";
    out << "    \"cpu_time_compensated\": " << snap.sk_cpu_time_compensated << ",\n";
    out << "    \"ram_compensated\": " << snap.sk_ram_compensated << ",\n";
    out << "    \"jit_ns_per_ins\": " << snap.sk_jit_ns_per_ins << ",\n";
    out << "    \"qpc_freq_hz\": " << snap.sk_qpc_freq_hz << ",\n";
    out << "    \"traces_compiled\": " << snap.sk_traces_compiled << ",\n";
    out << "    \"jit_calibration_samples\": " << snap.sk_jit_calibration_samples << "\n";
    out << "  },\n";
    out << "  \"taxonomy_coverage\": {\n";
    out << "    \"transparency_structural\": {\n";
    for (int i = TAX_CACHE_SIGNATURE; i <= TAX_THREAD_LOCAL_STORAGE; ++i)
        WriteLeafJson(out, snap, static_cast<TaxonomyLeaf>(i), i < TAX_THREAD_LOCAL_STORAGE);
    out << "    },\n";
    out << "    \"transparency_temporal\": {\n";
    for (int i = TAX_UNSUPPORTED_BEHAVIORS; i <= TAX_RAM_USAGE; ++i)
        WriteLeafJson(out, snap, static_cast<TaxonomyLeaf>(i), i < TAX_RAM_USAGE);
    out << "    },\n";
    out << "    \"overhead\": {\n";
    for (int i = TAX_COMPILING_TIME; i <= TAX_LOADING_TIME; ++i)
        WriteLeafJson(out, snap, static_cast<TaxonomyLeaf>(i), i < TAX_LOADING_TIME);
    out << "    }\n";
    out << "  },\n";

    // High-level evasion verdict separating OS noise from target-originated evasion
    uint64_t totalTarget = 0;
    uint64_t totalSystem = 0;
    uint32_t distinctTargetTechniques = 0;
    for (int i = 0; i < TAX_LEAF_COUNT; ++i)
    {
        totalTarget += snap.leaves[i].target_calls;
        totalSystem += snap.leaves[i].system_calls;
        if (snap.leaves[i].target_calls > 0)
            ++distinctTargetTechniques;
    }
    const bool evasionDetected = (distinctTargetTechniques > 0) || (snap.total_direct_syscalls > 0);
    out << "  \"evasion_verdict\": {\n";
    out << "    \"evasion_detected\": " << (evasionDetected ? "true" : "false") << ",\n";
    out << "    \"distinct_target_techniques\": " << distinctTargetTechniques << ",\n";
    out << "    \"total_target_evasion_calls\": " << totalTarget << ",\n";
    out << "    \"total_system_noise_calls\": " << totalSystem << ",\n";
    out << "    \"direct_syscalls_detected\": " << snap.total_direct_syscalls << "\n";
    out << "  }\n";
    out << "}\n";
    out.close();
}
