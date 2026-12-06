#pragma once
#ifndef MODULE_COUNTERS_H
#define MODULE_COUNTERS_H

#include "pin.H"
#include <cstdint>
#include <string>

// Internal telemetry for TOMWare.M v2 (schema v2).
// Maps runtime interceptions and mitigations directly to the 19-leaf
// Anti-Instrumentation Evasion Taxonomy (Transparency-Structural,
// Transparency-Temporal, and Overhead).
// Off by default (-mc 0): rigorously zero overhead.
// When enabled (-mc 1), updates are purely in-memory; JSON is flushed only
// on ApplicationStart / PrepareForFini / Fini (no per-call disk I/O).

enum TaxonomyLeaf
{
    // Transparency-Structural (11)
    TAX_CACHE_SIGNATURE = 0,
    TAX_CODE_PATTERNS,
    TAX_COMMAND_LINE_ARGUMENTS,
    TAX_DBI_FINGERPRINTS,
    TAX_DEBUG_FLAG,
    TAX_ENVIRONMENT_VARIABLES,
    TAX_EVENT_HANDLES,
    TAX_PARENT_PROCESS,
    TAX_PROCESS_HANDLES,
    TAX_SYSTEM_LIBRARY_HOOKS,
    TAX_THREAD_LOCAL_STORAGE,

    // Transparency-Temporal (4)
    TAX_UNSUPPORTED_BEHAVIORS,
    TAX_MAXIMUM_HANDLES,
    TAX_MEMORY_PAGE_GUARD,
    TAX_RAM_USAGE,

    // Overhead (4)
    TAX_COMPILING_TIME,
    TAX_CPU_TIME,
    TAX_EXECUTION_TIME,
    TAX_LOADING_TIME,

    TAX_LEAF_COUNT
};

void ModuleCounters_Init();
bool ModuleCounters_IsEnabled();
void ModuleCounters_DumpJson();

// Generic taxonomy leaf recorder
void ModuleCounters_Taxonomy_Record(TaxonomyLeaf leaf, bool mitigated);
void ModuleCounters_Taxonomy_RecordWithOrigin(
    TaxonomyLeaf leaf, bool isTargetOrigin, bool isDirectSyscall, bool mitigated);
void ModuleCounters_RecordDirectSyscall();

// AntiDebug (-dd)
void ModuleCounters_AntiDebug_OnInit();
void ModuleCounters_AntiDebug_OnSanitize(int bdBefore, int bdAfter, unsigned long ntgBefore, unsigned long ntgAfter, bool fault);
void ModuleCounters_AntiDebug_OnSyscallMasked();
void ModuleCounters_AntiDebug_OnTrapNeutralized();

// ProcessEnum (-dp)
void ModuleCounters_ProcessEnum_OnCall();
void ModuleCounters_ProcessEnum_OnProcessExamined(bool filtered);
void ModuleCounters_ProcessEnum_OnModuleExamined(bool filtered);
void ModuleCounters_ProcessEnum_OnUnmodified();
void ModuleCounters_ProcessEnum_OnParentSpoofed();
void ModuleCounters_ProcessEnum_OnHandleFiltered();
void ModuleCounters_ProcessEnum_OnEventFiltered();
void ModuleCounters_ProcessEnum_OnHandleCountAdjusted();

// SanitizePinEnvVars (-de)
void ModuleCounters_Env_OnExamined();
void ModuleCounters_Env_OnPinFound();
void ModuleCounters_Env_OnSanitized();
void ModuleCounters_Env_OnFault();
void ModuleCounters_Env_OnCmdLineSanitized();

// InstMemcmpMask (-dm)
void ModuleCounters_Memcmp_OnIntercept();
void ModuleCounters_Memcmp_OnSignatureMatched();
void ModuleCounters_Memcmp_OnModified();
void ModuleCounters_Memcmp_OnForwarded();
void ModuleCounters_Mem_OnVirtualQueryMasked();
void ModuleCounters_Mem_OnPageGuardPreserved();

// SkewMask (-do)
void ModuleCounters_Skew_OnSleep(double requestedMs, double observedMs);
void ModuleCounters_Skew_OnTimeQuery(INT64 skewTicksApplied);
void ModuleCounters_Skew_OnRegression();
void ModuleCounters_Skew_OnRdtscVirtualized();
void ModuleCounters_Skew_OnJitCompileTicks(INT64 ticks);
void ModuleCounters_Skew_OnImageLoadTicks(INT64 ticks);
void ModuleCounters_Skew_OnCpuTimeCompensated();
void ModuleCounters_Skew_OnRamCompensated();
void ModuleCounters_Skew_SetJitCalibration(double nsPerIns, double qpcFreqHz, UINT64 tracesCompiled, UINT64 calibrationSamples);

#endif // MODULE_COUNTERS_H
