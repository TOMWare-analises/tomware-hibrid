/********************************************************************************
 *  SkewMask.cpp — TOMWare v2 Unified Monotonic Virtual Clock & Resource Mask   *
 *  Taxonomy coverage:                                                          *
 *    - Execution Time   (Overhead — RDTSC/RDTSCP, QPC, GTC64, Sleep, FileTime) *
 *    - Compiling Time   (Overhead — Pin JIT trace-translation accounting)      *
 *    - Loading Time     (Overhead — LoadLibrary/image-load latency accounting) *
 *    - CPU Time         (Overhead — GetProcessTimes/ThreadTimes/CycleTime)     *
 *    - Ram Usage        (Transparency-Temporal — VmCounters/ProcessMemoryInfo) *
 ********************************************************************************/
#include "SkewMask.h"
#include "CallerAttribution.h"
#include "DbiArtifactRegistry.h"
#include "SyscallDispatcher.h"
#include "TomwareLog.h"
#include "ModuleCounters.h"
#include "utils.h"

#include <cstdint>
#include <cstring>
#include <intrin.h>
#include <string>

static bool g_skEnableOverhead = false;
static bool g_skEnableTemporal = false;

// -----------------------------------------------------------------------------
// Global Virtual Clock state (64-bit thread-safe & strictly monotonic)
// -----------------------------------------------------------------------------

static PIN_LOCK g_clockLock;
static bool g_clockInit = false;

static int64_t g_qpcSkewTicks = 0;       // Accumulated overhead in QPC ticks
static double g_qpcFreqHz = 0.0;         // QueryPerformanceFrequency
static double g_tscPerQpcTick = 100.0;   // Calibrated TSC cycles per QPC tick
static bool g_tscCalibrated = false;

// Monotonic guards per clock domain (ensures virtual time NEVER goes backward)
static int64_t g_lastQpc = 0;
static int64_t g_lastRdtsc = 0;
static int64_t g_lastGtc64 = 0;
static int64_t g_lastFileTime = 0;
static int64_t g_lastInterruptTime = 0;
static int64_t g_lastSysTime = 0;

// Thread-local reentrancy guard so Sleep -> SleepEx -> NtDelayExecution never double-counts
static TLS_KEY g_delayDepthKey = INVALID_TLS_KEY;

// Runtime-calibrated Pin JIT overhead per cold translated instruction (nanoseconds).
// Starts at a conservative seed and is refined with an EMA of measured TRACE compile cost.
static const double TOMWARE_JIT_NS_PER_INS_SEED = 250.0;
static const double TOMWARE_JIT_NS_PER_INS_MIN = 50.0;
static const double TOMWARE_JIT_NS_PER_INS_MAX = 2500.0;
static double g_jitNsPerIns = TOMWARE_JIT_NS_PER_INS_SEED;
static UINT64 g_jitCalibrationSamples = 0;

// -----------------------------------------------------------------------------
// Original WinAPI / NT pointers (each patched at most once!)
// -----------------------------------------------------------------------------

static WindowsAPI::BOOL(WINAPI* pQPC)(WindowsAPI::LARGE_INTEGER*) = nullptr;
static void(WINAPI* pSleep)(WindowsAPI::DWORD) = nullptr;
static WindowsAPI::DWORD(WINAPI* pSleepEx)(WindowsAPI::DWORD, WindowsAPI::BOOL) = nullptr;
static WindowsAPI::DWORD(WINAPI* pGTC)(void) = nullptr;
static uint64_t(WINAPI* pGTC64)(void) = nullptr;
static void(WINAPI* pGSTPFT)(WindowsAPI::LPFILETIME) = nullptr;
static void(WINAPI* pGSTAFT)(WindowsAPI::LPFILETIME) = nullptr;
static void(WINAPI* pQITP)(uint64_t*) = nullptr;
static WindowsAPI::BOOL(WINAPI* pQUIT)(uint64_t*) = nullptr;
static WindowsAPI::DWORD(WINAPI* pTimeGetTime)(void) = nullptr;

static WindowsAPI::BOOL(WINAPI* pGetProcessTimes)(
    WindowsAPI::HANDLE, WindowsAPI::LPFILETIME, WindowsAPI::LPFILETIME,
    WindowsAPI::LPFILETIME, WindowsAPI::LPFILETIME) = nullptr;
static WindowsAPI::BOOL(WINAPI* pGetThreadTimes)(
    WindowsAPI::HANDLE, WindowsAPI::LPFILETIME, WindowsAPI::LPFILETIME,
    WindowsAPI::LPFILETIME, WindowsAPI::LPFILETIME) = nullptr;
static WindowsAPI::BOOL(WINAPI* pQueryProcessCycleTime)(WindowsAPI::HANDLE, uint64_t*) = nullptr;
static WindowsAPI::BOOL(WINAPI* pQueryThreadCycleTime)(WindowsAPI::HANDLE, uint64_t*) = nullptr;
static WindowsAPI::BOOL(WINAPI* pGetProcessMemoryInfo)(
    WindowsAPI::HANDLE, WindowsAPI::PPROCESS_MEMORY_COUNTERS, WindowsAPI::DWORD) = nullptr;

static WindowsAPI::HMODULE(WINAPI* pLoadLibraryA)(WindowsAPI::LPCSTR) = nullptr;
static WindowsAPI::HMODULE(WINAPI* pLoadLibraryW)(WindowsAPI::LPCWSTR) = nullptr;
static WindowsAPI::HMODULE(WINAPI* pLoadLibraryExA)(WindowsAPI::LPCSTR, WindowsAPI::HANDLE, WindowsAPI::DWORD) = nullptr;
static WindowsAPI::HMODULE(WINAPI* pLoadLibraryExW)(WindowsAPI::LPCWSTR, WindowsAPI::HANDLE, WindowsAPI::DWORD) = nullptr;

using RtlQueryPerformanceCounterFn = WindowsAPI::BOOL(NTAPI*)(WindowsAPI::PLARGE_INTEGER);
static RtlQueryPerformanceCounterFn pRtlQueryPerformanceCounter = nullptr;

// -----------------------------------------------------------------------------
// Raw QPC helper & clock calibration
// -----------------------------------------------------------------------------

static inline int64_t RawQpcNow()
{
    WindowsAPI::LARGE_INTEGER v;
    v.QuadPart = 0;
    if (pQPC)
        pQPC(&v);
    else
        WindowsAPI::QueryPerformanceCounter(&v);
    return static_cast<int64_t>(v.QuadPart);
}

static void EnsureClockCalibration()
{
    if (g_qpcFreqHz <= 0.0)
    {
        WindowsAPI::LARGE_INTEGER fq;
        fq.QuadPart = 0;
        if (WindowsAPI::QueryPerformanceFrequency(&fq) && fq.QuadPart > 0)
            g_qpcFreqHz = static_cast<double>(fq.QuadPart);
        else
            g_qpcFreqHz = 10000000.0;
    }

    if (!g_tscCalibrated)
    {
        g_tscCalibrated = true;
        const int64_t q0 = RawQpcNow();
        const uint64_t t0 = __rdtsc();
        // Short spin (~2 ms) to calibrate TSC-to-QPC frequency ratio cleanly.
        const int64_t targetDelta = static_cast<int64_t>(g_qpcFreqHz * 0.002);
        int64_t q1 = q0;
        while ((q1 - q0) < targetDelta)
            q1 = RawQpcNow();
        const uint64_t t1 = __rdtsc();
        if (q1 > q0 && t1 > t0)
        {
            double ratio = static_cast<double>(t1 - t0) / static_cast<double>(q1 - q0);
            if (ratio >= 1.0 && ratio <= 4000.0)
                g_tscPerQpcTick = ratio;
        }
    }
}

static inline void AccumulateSkewTicks(int64_t deltaTicks)
{
    if (deltaTicks <= 0)
        return;
    PIN_GetLock(&g_clockLock, 1);
    g_qpcSkewTicks += deltaTicks;
    PIN_ReleaseLock(&g_clockLock);
}

static inline int64_t CurrentSkewTicks()
{
    PIN_GetLock(&g_clockLock, 1);
    const int64_t val = g_qpcSkewTicks;
    PIN_ReleaseLock(&g_clockLock);
    return val;
}

static inline int64_t SkewTo100ns(int64_t skewTicks)
{
    if (g_qpcFreqHz <= 0.0 || skewTicks <= 0)
        return 0;
    return static_cast<int64_t>(static_cast<double>(skewTicks) * 10000000.0 / g_qpcFreqHz);
}

static inline int64_t SkewToMs(int64_t skewTicks)
{
    if (g_qpcFreqHz <= 0.0 || skewTicks <= 0)
        return 0;
    return static_cast<int64_t>(static_cast<double>(skewTicks) * 1000.0 / g_qpcFreqHz);
}

static inline int64_t SkewToTsc(int64_t skewTicks)
{
    if (skewTicks <= 0)
        return 0;
    return static_cast<int64_t>(static_cast<double>(skewTicks) * g_tscPerQpcTick);
}

static int64_t ApplyMonotonicOffset(int64_t rawVal, int64_t offset, int64_t* lastGuard)
{
    int64_t virt = (rawVal > offset) ? (rawVal - offset) : 0;
    bool regressed = false;

    PIN_GetLock(&g_clockLock, 1);
    if (*lastGuard != 0 && virt < *lastGuard)
    {
        virt = *lastGuard + 1;
        regressed = true;
    }
    *lastGuard = virt;
    PIN_ReleaseLock(&g_clockLock);

    if (regressed)
        ModuleCounters_Skew_OnRegression();
    return virt;
}

// -----------------------------------------------------------------------------
// Thread-local reentrancy helper for delay APIs
// -----------------------------------------------------------------------------

static intptr_t GetDelayDepth()
{
    if (g_delayDepthKey == INVALID_TLS_KEY)
        return 0;
    return reinterpret_cast<intptr_t>(PIN_GetThreadData(g_delayDepthKey, PIN_ThreadId()));
}

static void SetDelayDepth(intptr_t depth)
{
    if (g_delayDepthKey == INVALID_TLS_KEY)
        return;
    PIN_SetThreadData(g_delayDepthKey, reinterpret_cast<void*>(depth), PIN_ThreadId());
}

static void RecordDelaySkew(int64_t t0, int64_t t1, double expectedMs)
{
    if (g_qpcFreqHz <= 0.0 || t1 <= t0)
        return;

    const int64_t ticksExpected = static_cast<int64_t>(expectedMs * (g_qpcFreqHz / 1000.0));
    const int64_t ticksReal = t1 - t0;
    if (ticksReal > ticksExpected)
        AccumulateSkewTicks(ticksReal - ticksExpected);

    const double observedMs = static_cast<double>(ticksReal) * 1000.0 / g_qpcFreqHz;
    ModuleCounters_Skew_OnSleep(expectedMs, observedMs);
}

// -----------------------------------------------------------------------------
// Layer 2: Execution Time hooks (Sleep / SleepEx / QPC / GTC / FileTime / timeGetTime)
// -----------------------------------------------------------------------------

static void WINAPI Hook_Sleep(WindowsAPI::DWORD ms)
{
    EnsureClockCalibration();
    if (!pSleep)
        return;

    if (ms == INFINITE || ms == 0 || GetDelayDepth() > 0)
    {
        pSleep(ms);
        return;
    }

    SetDelayDepth(1);
    const int64_t t0 = RawQpcNow();
    pSleep(ms);
    const int64_t t1 = RawQpcNow();
    SetDelayDepth(0);

    RecordDelaySkew(t0, t1, static_cast<double>(ms));
}

static WindowsAPI::DWORD WINAPI Hook_SleepEx(WindowsAPI::DWORD ms, WindowsAPI::BOOL alertable)
{
    EnsureClockCalibration();
    if (!pSleepEx)
        return 0;

    // Never compute expectedMs for INFINITE or reentrant calls (fixes v1 SleepEx hang/corruption).
    if (ms == INFINITE || ms == 0 || GetDelayDepth() > 0)
        return pSleepEx(ms, alertable);

    SetDelayDepth(1);
    const int64_t t0 = RawQpcNow();
    const WindowsAPI::DWORD rv = pSleepEx(ms, alertable);
    const int64_t t1 = RawQpcNow();
    SetDelayDepth(0);

    // Only accumulate skew if wait completed normally (not interrupted early by APC/IO completion).
    if (rv == 0)
        RecordDelaySkew(t0, t1, static_cast<double>(ms));
    return rv;
}

static WindowsAPI::BOOL WINAPI Hook_QPC(WindowsAPI::LARGE_INTEGER* out)
{
    EnsureClockCalibration();
    if (!pQPC)
        return FALSE;
    const WindowsAPI::BOOL ok = pQPC(out);
    if (ok && out)
    {
        const int64_t skew = CurrentSkewTicks();
        out->QuadPart = ApplyMonotonicOffset(static_cast<int64_t>(out->QuadPart), skew, &g_lastQpc);
        ModuleCounters_Skew_OnTimeQuery(skew);
    }
    return ok;
}

static WindowsAPI::BOOL NTAPI Hook_RtlQueryPerformanceCounter(WindowsAPI::PLARGE_INTEGER out)
{
    EnsureClockCalibration();
    if (!pRtlQueryPerformanceCounter)
        return FALSE;
    const WindowsAPI::BOOL ok = pRtlQueryPerformanceCounter(out);
    if (ok && out)
    {
        const int64_t skew = CurrentSkewTicks();
        out->QuadPart = ApplyMonotonicOffset(static_cast<int64_t>(out->QuadPart), skew, &g_lastQpc);
        ModuleCounters_Skew_OnTimeQuery(skew);
    }
    return ok;
}

static uint64_t WINAPI Hook_GTC64()
{
    EnsureClockCalibration();
    if (!pGTC64)
        return 0;
    const uint64_t raw = pGTC64();
    const int64_t skew = CurrentSkewTicks();
    const int64_t msOff = SkewToMs(skew);
    const int64_t virt = ApplyMonotonicOffset(static_cast<int64_t>(raw), msOff, &g_lastGtc64);
    ModuleCounters_Skew_OnTimeQuery(skew);
    return static_cast<uint64_t>(virt);
}

static WindowsAPI::DWORD WINAPI Hook_GTC()
{
    EnsureClockCalibration();
    if (pGTC64)
        return static_cast<WindowsAPI::DWORD>(Hook_GTC64() & 0xFFFFFFFFULL);
    if (!pGTC)
        return 0;
    const WindowsAPI::DWORD raw = pGTC();
    const int64_t skew = CurrentSkewTicks();
    const int64_t msOff = SkewToMs(skew);
    ModuleCounters_Skew_OnTimeQuery(skew);
    return (raw > static_cast<WindowsAPI::DWORD>(msOff))
        ? (raw - static_cast<WindowsAPI::DWORD>(msOff))
        : 0;
}

static WindowsAPI::DWORD WINAPI Hook_TimeGetTime()
{
    EnsureClockCalibration();
    if (!pTimeGetTime)
        return 0;
    const WindowsAPI::DWORD raw = pTimeGetTime();
    const int64_t skew = CurrentSkewTicks();
    const int64_t msOff = SkewToMs(skew);
    ModuleCounters_Skew_OnTimeQuery(skew);
    return (raw > static_cast<WindowsAPI::DWORD>(msOff))
        ? (raw - static_cast<WindowsAPI::DWORD>(msOff))
        : 0;
}

static void CompensateFileTime(WindowsAPI::LPFILETIME ft, int64_t* guard)
{
    if (!ft)
        return;
    const int64_t skew = CurrentSkewTicks();
    const int64_t off100ns = SkewTo100ns(skew);
    int64_t raw = (static_cast<int64_t>(ft->dwHighDateTime) << 32)
        | static_cast<uint64_t>(ft->dwLowDateTime);
    int64_t virt = ApplyMonotonicOffset(raw, off100ns, guard);
    ft->dwLowDateTime = static_cast<WindowsAPI::DWORD>(virt & 0xFFFFFFFFULL);
    ft->dwHighDateTime = static_cast<WindowsAPI::DWORD>((static_cast<uint64_t>(virt) >> 32) & 0xFFFFFFFFULL);
    ModuleCounters_Skew_OnTimeQuery(skew);
}

static void WINAPI Hook_GSTPFT(WindowsAPI::LPFILETIME ft)
{
    EnsureClockCalibration();
    if (!pGSTPFT)
        return;
    pGSTPFT(ft);
    CompensateFileTime(ft, &g_lastFileTime);
}

static void WINAPI Hook_GSTAFT(WindowsAPI::LPFILETIME ft)
{
    EnsureClockCalibration();
    if (!pGSTAFT)
        return;
    pGSTAFT(ft);
    CompensateFileTime(ft, &g_lastFileTime);
}

static void WINAPI Hook_QITP(uint64_t* interruptTime)
{
    EnsureClockCalibration();
    if (!pQITP)
        return;
    pQITP(interruptTime);
    if (interruptTime)
    {
        const int64_t skew = CurrentSkewTicks();
        const int64_t virt = ApplyMonotonicOffset(
            static_cast<int64_t>(*interruptTime), SkewTo100ns(skew), &g_lastInterruptTime);
        *interruptTime = static_cast<uint64_t>(virt);
        ModuleCounters_Skew_OnTimeQuery(skew);
    }
}

static WindowsAPI::BOOL WINAPI Hook_QUIT(uint64_t* unbiasedTime)
{
    EnsureClockCalibration();
    if (!pQUIT)
        return FALSE;
    const WindowsAPI::BOOL ok = pQUIT(unbiasedTime);
    if (ok && unbiasedTime)
    {
        const int64_t skew = CurrentSkewTicks();
        const int64_t virt = ApplyMonotonicOffset(
            static_cast<int64_t>(*unbiasedTime), SkewTo100ns(skew), &g_lastInterruptTime);
        *unbiasedTime = static_cast<uint64_t>(virt);
        ModuleCounters_Skew_OnTimeQuery(skew);
    }
    return ok;
}

// -----------------------------------------------------------------------------
// Layer 2: Loading Time hooks (LoadLibraryA/W/ExA/ExW)
// -----------------------------------------------------------------------------

static void RecordDllLoadOverhead(int64_t t0, int64_t t1)
{
    if (g_qpcFreqHz <= 0.0 || t1 <= t0)
        return;
    const int64_t elapsed = t1 - t0;
    // Subtract typical ~0.5 ms native LoadLibrary baseline; fold Pin's symbol-parsing
    // and JIT-init latency (~80% of excess) into the virtual clock.
    const int64_t nativeBaselineTicks = static_cast<int64_t>(g_qpcFreqHz * 0.0005);
    if (elapsed > nativeBaselineTicks)
    {
        const int64_t excess = static_cast<int64_t>((elapsed - nativeBaselineTicks) * 0.80);
        if (excess > 0)
        {
            AccumulateSkewTicks(excess);
            ModuleCounters_Skew_OnImageLoadTicks(excess);
        }
    }
}

static WindowsAPI::HMODULE WINAPI Hook_LoadLibraryA(WindowsAPI::LPCSTR libName)
{
    EnsureClockCalibration();
    if (!pLoadLibraryA)
        return nullptr;
    const int64_t t0 = RawQpcNow();
    WindowsAPI::HMODULE h = pLoadLibraryA(libName);
    const int64_t t1 = RawQpcNow();
    if (h)
        RecordDllLoadOverhead(t0, t1);
    return h;
}

static WindowsAPI::HMODULE WINAPI Hook_LoadLibraryW(WindowsAPI::LPCWSTR libName)
{
    EnsureClockCalibration();
    if (!pLoadLibraryW)
        return nullptr;
    const int64_t t0 = RawQpcNow();
    WindowsAPI::HMODULE h = pLoadLibraryW(libName);
    const int64_t t1 = RawQpcNow();
    if (h)
        RecordDllLoadOverhead(t0, t1);
    return h;
}

static WindowsAPI::HMODULE WINAPI Hook_LoadLibraryExA(
    WindowsAPI::LPCSTR libName, WindowsAPI::HANDLE hFile, WindowsAPI::DWORD flags)
{
    EnsureClockCalibration();
    if (!pLoadLibraryExA)
        return nullptr;
    const int64_t t0 = RawQpcNow();
    WindowsAPI::HMODULE h = pLoadLibraryExA(libName, hFile, flags);
    const int64_t t1 = RawQpcNow();
    if (h)
        RecordDllLoadOverhead(t0, t1);
    return h;
}

static WindowsAPI::HMODULE WINAPI Hook_LoadLibraryExW(
    WindowsAPI::LPCWSTR libName, WindowsAPI::HANDLE hFile, WindowsAPI::DWORD flags)
{
    EnsureClockCalibration();
    if (!pLoadLibraryExW)
        return nullptr;
    const int64_t t0 = RawQpcNow();
    WindowsAPI::HMODULE h = pLoadLibraryExW(libName, hFile, flags);
    const int64_t t1 = RawQpcNow();
    if (h)
        RecordDllLoadOverhead(t0, t1);
    return h;
}

// -----------------------------------------------------------------------------
// Layer 2: CPU Time & RAM Usage hooks
// -----------------------------------------------------------------------------

static void ScaleCpuFileTime(WindowsAPI::LPFILETIME ft, int64_t subtract100ns)
{
    if (!ft || subtract100ns <= 0)
        return;
    int64_t val = (static_cast<int64_t>(ft->dwHighDateTime) << 32)
        | static_cast<uint64_t>(ft->dwLowDateTime);
    if (val > subtract100ns + 10000)
        val -= subtract100ns;
    else if (val > 10000)
        val = val / 4;
    ft->dwLowDateTime = static_cast<WindowsAPI::DWORD>(val & 0xFFFFFFFFULL);
    ft->dwHighDateTime = static_cast<WindowsAPI::DWORD>((static_cast<uint64_t>(val) >> 32) & 0xFFFFFFFFULL);
}

static WindowsAPI::BOOL WINAPI Hook_GetProcessTimes(
    WindowsAPI::HANDLE hProcess,
    WindowsAPI::LPFILETIME lpCreationTime,
    WindowsAPI::LPFILETIME lpExitTime,
    WindowsAPI::LPFILETIME lpKernelTime,
    WindowsAPI::LPFILETIME lpUserTime)
{
    if (!pGetProcessTimes || !pGetProcessTimes(hProcess, lpCreationTime, lpExitTime, lpKernelTime, lpUserTime))
        return FALSE;

    // Avoid double-subtraction when NtQueryInformationProcess(ProcessTimes) is active at syscall layer.
    if (!SyscallDispatcher_HasSsn(SYSCALL_NT_QUERY_INFORMATION_PROCESS)
        && DbiRegistry_IsCurrentProcessHandle(hProcess))
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        const int64_t sub100ns = SkewTo100ns(CurrentSkewTicks());
        ScaleCpuFileTime(lpUserTime, sub100ns);
        ModuleCounters_Skew_OnCpuTimeCompensated();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_CPU_TIME, isTarget, false, true);
    }
    return TRUE;
}

static WindowsAPI::BOOL WINAPI Hook_GetThreadTimes(
    WindowsAPI::HANDLE hThread,
    WindowsAPI::LPFILETIME lpCreationTime,
    WindowsAPI::LPFILETIME lpExitTime,
    WindowsAPI::LPFILETIME lpKernelTime,
    WindowsAPI::LPFILETIME lpUserTime)
{
    if (!pGetThreadTimes || !pGetThreadTimes(hThread, lpCreationTime, lpExitTime, lpKernelTime, lpUserTime))
        return FALSE;

    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    const int64_t sub100ns = SkewTo100ns(CurrentSkewTicks());
    ScaleCpuFileTime(lpUserTime, sub100ns);
    ModuleCounters_Skew_OnCpuTimeCompensated();
    ModuleCounters_Taxonomy_RecordWithOrigin(TAX_CPU_TIME, isTarget, false, true);
    return TRUE;
}

static WindowsAPI::BOOL WINAPI Hook_QueryProcessCycleTime(WindowsAPI::HANDLE hProcess, uint64_t* cycleTime)
{
    if (!pQueryProcessCycleTime || !pQueryProcessCycleTime(hProcess, cycleTime))
        return FALSE;

    if (cycleTime && DbiRegistry_IsCurrentProcessHandle(hProcess))
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        const uint64_t sub = static_cast<uint64_t>(SkewToTsc(CurrentSkewTicks()));
        if (*cycleTime > sub + 100000ULL)
            *cycleTime -= sub;
        else
            *cycleTime /= 4;
        ModuleCounters_Skew_OnCpuTimeCompensated();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_CPU_TIME, isTarget, false, true);
    }
    return TRUE;
}

static WindowsAPI::BOOL WINAPI Hook_QueryThreadCycleTime(WindowsAPI::HANDLE hThread, uint64_t* cycleTime)
{
    if (!pQueryThreadCycleTime || !pQueryThreadCycleTime(hThread, cycleTime))
        return FALSE;

    if (cycleTime)
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        const uint64_t sub = static_cast<uint64_t>(SkewToTsc(CurrentSkewTicks()));
        if (*cycleTime > sub + 100000ULL)
            *cycleTime -= sub;
        else
            *cycleTime /= 4;
        ModuleCounters_Skew_OnCpuTimeCompensated();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_CPU_TIME, isTarget, false, true);
    }
    return TRUE;
}

static SIZE_T SubtractRamDelta(SIZE_T rawBytes, SIZE_T delta)
{
    const SIZE_T floorBytes = 2 * 1024 * 1024; // 2 MB realistic floor
    if (delta == 0 || rawBytes <= floorBytes)
        return rawBytes;
    if (rawBytes > delta + floorBytes)
        return rawBytes - delta;
    return floorBytes;
}

static WindowsAPI::BOOL WINAPI Hook_GetProcessMemoryInfo(
    WindowsAPI::HANDLE hProcess,
    WindowsAPI::PPROCESS_MEMORY_COUNTERS ppsmemCounters,
    WindowsAPI::DWORD cb)
{
    if (!pGetProcessMemoryInfo || !pGetProcessMemoryInfo(hProcess, ppsmemCounters, cb))
        return FALSE;

    if (ppsmemCounters && DbiRegistry_IsCurrentProcessHandle(hProcess))
    {
        SIZE_T delta = DbiRegistry_GetBaselineRamDeltaBytes();
        const SIZE_T nativeTargetBytes = 6 * 1024 * 1024;
        if (ppsmemCounters->WorkingSetSize > nativeTargetBytes + 4 * 1024 * 1024)
        {
            const SIZE_T dynamicDelta = ppsmemCounters->WorkingSetSize - nativeTargetBytes;
            if (dynamicDelta > delta)
                delta = dynamicDelta;
        }
        if (delta > 0 && ppsmemCounters->WorkingSetSize > nativeTargetBytes + 4 * 1024 * 1024)
        {
            const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
            ppsmemCounters->WorkingSetSize = SubtractRamDelta(ppsmemCounters->WorkingSetSize, delta);
            ppsmemCounters->PeakWorkingSetSize = SubtractRamDelta(ppsmemCounters->PeakWorkingSetSize, delta);
            ppsmemCounters->PagefileUsage = SubtractRamDelta(ppsmemCounters->PagefileUsage, delta);
            ppsmemCounters->PeakPagefileUsage = SubtractRamDelta(ppsmemCounters->PeakPagefileUsage, delta);

            if (cb >= sizeof(WindowsAPI::PROCESS_MEMORY_COUNTERS_EX))
            {
                auto* ex = reinterpret_cast<WindowsAPI::PPROCESS_MEMORY_COUNTERS_EX>(ppsmemCounters);
                ex->PrivateUsage = SubtractRamDelta(ex->PrivateUsage, delta);
            }
            ModuleCounters_Skew_OnRamCompensated();
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_RAM_USAGE, isTarget, false, true);
        }
    }
    return TRUE;
}

// -----------------------------------------------------------------------------
// Layer 3: Syscall-level Timing, CPU Time & RAM Usage interception
// -----------------------------------------------------------------------------

static void OnNtDelayExecutionEntry(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state)
{
    if (GetDelayDepth() > 0)
        return; // Already accounted by Hook_Sleep / Hook_SleepEx

    WindowsAPI::PLARGE_INTEGER interval =
        reinterpret_cast<WindowsAPI::PLARGE_INTEGER>(state->args[1]);
    if (!interval)
        return;

    WindowsAPI::LARGE_INTEGER localInterval;
    if (PIN_SafeCopy(&localInterval, interval, sizeof(localInterval)) != sizeof(localInterval))
        return;

    // Only relative negative intervals up to 300 seconds are measured.
    if (localInterval.QuadPart < 0 && localInterval.QuadPart > -3000000000LL)
    {
        EnsureClockCalibration();
        state->userData[0] = 1;
        state->userData[1] = static_cast<uint64_t>(-localInterval.QuadPart); // 100ns units
        state->userData[2] = static_cast<uint64_t>(RawQpcNow());
    }
}

static void OnNtDelayExecutionExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT retVal)
{
    if (state->userData[0] == 1 && static_cast<NTSTATUS>(retVal) == STATUS_SUCCESS)
    {
        const int64_t t0 = static_cast<int64_t>(state->userData[2]);
        const int64_t t1 = RawQpcNow();
        const double expectedMs = static_cast<double>(state->userData[1]) / 10000.0;
        RecordDelaySkew(t0, t1, expectedMs);
    }
}

static void OnNtQueryPerformanceCounterExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT retVal)
{
    if (static_cast<NTSTATUS>(retVal) != STATUS_SUCCESS)
        return;

    WindowsAPI::PLARGE_INTEGER pCounter =
        reinterpret_cast<WindowsAPI::PLARGE_INTEGER>(state->args[0]);
    if (!pCounter)
        return;

    WindowsAPI::LARGE_INTEGER val;
    if (PIN_SafeCopy(&val, pCounter, sizeof(val)) == sizeof(val))
    {
        EnsureClockCalibration();
        const int64_t skew = CurrentSkewTicks();
        val.QuadPart = ApplyMonotonicOffset(static_cast<int64_t>(val.QuadPart), skew, &g_lastQpc);
        PIN_SafeCopy(pCounter, &val, sizeof(val));
        ModuleCounters_Skew_OnTimeQuery(skew);
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_EXECUTION_TIME,
            CallerAttribution_IsTargetOrigin(state->callerOrigin),
            state->isDirectSyscall,
            true);
    }
}

static void OnNtQuerySystemTimeExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT retVal)
{
    if (static_cast<NTSTATUS>(retVal) != STATUS_SUCCESS)
        return;

    int64_t* pTime = reinterpret_cast<int64_t*>(state->args[0]);
    if (!pTime)
        return;

    int64_t raw = 0;
    if (PIN_SafeCopy(&raw, pTime, sizeof(raw)) == sizeof(raw))
    {
        EnsureClockCalibration();
        const int64_t skew = CurrentSkewTicks();
        const int64_t virt = ApplyMonotonicOffset(raw, SkewTo100ns(skew), &g_lastSysTime);
        PIN_SafeCopy(pTime, &virt, sizeof(virt));
        ModuleCounters_Skew_OnTimeQuery(skew);
    }
}

static void OnNtQueryInformationProcessExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT retVal)
{
    if (static_cast<NTSTATUS>(retVal) != STATUS_SUCCESS)
        return;

    const WindowsAPI::HANDLE hProc = reinterpret_cast<WindowsAPI::HANDLE>(state->args[0]);
    const ULONG infoClass = static_cast<ULONG>(state->args[1]);
    void* infoBuf = reinterpret_cast<void*>(state->args[2]);
    const ULONG infoLen = static_cast<ULONG>(state->args[3]);

    if (!DbiRegistry_IsCurrentProcessHandle(hProc) || !infoBuf)
        return;

    if (g_skEnableOverhead
        && infoClass == static_cast<ULONG>(ProcessTimes)
        && infoLen >= sizeof(TOMWARE_KERNEL_USER_TIMES))
    {
        TOMWARE_KERNEL_USER_TIMES times;
        if (PIN_SafeCopy(&times, infoBuf, sizeof(times)) == sizeof(times))
        {
            const int64_t sub100ns = SkewTo100ns(CurrentSkewTicks());
            if (times.UserTime > sub100ns + 10000)
                times.UserTime -= sub100ns;
            else if (times.UserTime > 10000)
                times.UserTime /= 4;
            PIN_SafeCopy(infoBuf, &times, sizeof(times));
            ModuleCounters_Skew_OnCpuTimeCompensated();
            ModuleCounters_Taxonomy_RecordWithOrigin(
                TAX_CPU_TIME,
                CallerAttribution_IsTargetOrigin(state->callerOrigin),
                state->isDirectSyscall,
                true);
        }
    }
    else if (g_skEnableTemporal
        && infoClass == static_cast<ULONG>(ProcessVmCounters)
        && infoLen >= sizeof(TOMWARE_VM_COUNTERS_EX) - sizeof(SIZE_T))
    {
        TOMWARE_VM_COUNTERS_EX vm;
        std::memset(&vm, 0, sizeof(vm));
        const SIZE_T copyLen = (infoLen < sizeof(vm)) ? infoLen : sizeof(vm);
        if (PIN_SafeCopy(&vm, infoBuf, copyLen) == copyLen)
        {
            SIZE_T delta = DbiRegistry_GetBaselineRamDeltaBytes();
            const SIZE_T nativeTargetBytes = 6 * 1024 * 1024;
            if (vm.WorkingSetSize > nativeTargetBytes + 4 * 1024 * 1024)
            {
                const SIZE_T dynamicDelta = vm.WorkingSetSize - nativeTargetBytes;
                if (dynamicDelta > delta)
                    delta = dynamicDelta;
            }
            if (delta > 0)
            {
                vm.WorkingSetSize = SubtractRamDelta(vm.WorkingSetSize, delta);
                vm.PeakWorkingSetSize = SubtractRamDelta(vm.PeakWorkingSetSize, delta);
                vm.PagefileUsage = SubtractRamDelta(vm.PagefileUsage, delta);
                vm.PeakPagefileUsage = SubtractRamDelta(vm.PeakPagefileUsage, delta);
                if (copyLen >= sizeof(TOMWARE_VM_COUNTERS_EX))
                    vm.PrivateUsage = SubtractRamDelta(vm.PrivateUsage, delta);
                PIN_SafeCopy(infoBuf, &vm, copyLen);
                ModuleCounters_Skew_OnRamCompensated();
                ModuleCounters_Taxonomy_RecordWithOrigin(
                    TAX_RAM_USAGE,
                    CallerAttribution_IsTargetOrigin(static_cast<CallerOrigin>(state->callerOrigin)),
                    state->isDirectSyscall,
                    true);
            }
        }
    }
}

// -----------------------------------------------------------------------------
// Layer 4: Instruction-level RDTSC/RDTSCP virtualization & JIT Compiling Time
// -----------------------------------------------------------------------------

static volatile uint64_t g_tracesCompiledCounter = 0;
static uint64_t g_lastRdtscTraceCount = 0;
static int64_t g_extraRdtscJitSkew = 0;

static VOID AdjustRdtscRegisters(ADDRINT insAddr, ADDRINT* pGax, ADDRINT* pGdx)
{
    const uint64_t rawTsc =
        ((static_cast<uint64_t>(*pGdx) & 0xFFFFFFFFULL) << 32)
        | (static_cast<uint64_t>(*pGax) & 0xFFFFFFFFULL);

    const uint64_t curTraces = g_tracesCompiledCounter;
    int64_t skewTsc = SkewToTsc(CurrentSkewTicks()) + g_extraRdtscJitSkew;
    int64_t candidate = static_cast<int64_t>(rawTsc) - skewTsc;

    // If Pin JIT-compiled new traces between two consecutive RDTSC reads,
    // absorb the excess JIT compilation latency so cold-code timing stays native-like.
    bool absorbedJit = false;
    if (g_lastRdtsc > 0 && curTraces > g_lastRdtscTraceCount)
    {
        const int64_t delta = candidate - g_lastRdtsc;
        const int64_t nativeColdCap = 1200;
        if (delta > nativeColdCap)
        {
            const int64_t absorbed = delta - nativeColdCap;
            g_extraRdtscJitSkew += absorbed;
            skewTsc += absorbed;
            absorbedJit = true;
        }
    }
    g_lastRdtscTraceCount = curTraces;

    const int64_t virtTsc = ApplyMonotonicOffset(static_cast<int64_t>(rawTsc), skewTsc, &g_lastRdtsc);

    *pGax = static_cast<ADDRINT>(static_cast<uint64_t>(virtTsc) & 0xFFFFFFFFULL);
    *pGdx = static_cast<ADDRINT>((static_cast<uint64_t>(virtTsc) >> 32) & 0xFFFFFFFFULL);
    ModuleCounters_Skew_OnRdtscVirtualized();

    const bool isTarget = CallerAttribution_IsTargetOrigin(
        CallerAttribution_ClassifyAddress(insAddr));
    ModuleCounters_Taxonomy_RecordWithOrigin(TAX_EXECUTION_TIME, isTarget, false, true);
    if (absorbedJit)
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_COMPILING_TIME, isTarget, false, true);
}

static VOID SkewMask_OnTraceCompile(TRACE trace, VOID*)
{
    EnsureClockCalibration();
    const int64_t t0 = RawQpcNow();
    ++g_tracesCompiledCounter;

    uint32_t insCount = 0;
    for (BBL bbl = TRACE_BblHead(trace); BBL_Valid(bbl); bbl = BBL_Next(bbl))
    {
        for (INS ins = BBL_InsHead(bbl); INS_Valid(ins); ins = INS_Next(ins))
        {
            ++insCount;
            const OPCODE op = INS_Opcode(ins);
            if ((op == XED_ICLASS_RDTSC || op == XED_ICLASS_RDTSCP) && INS_IsValidForIpointAfter(ins))
            {
                INS_InsertCall(
                    ins, IPOINT_AFTER,
                    AFUNPTR(AdjustRdtscRegisters),
                    IARG_INST_PTR,
                    IARG_REG_REFERENCE, REG_GAX,
                    IARG_REG_REFERENCE, REG_GDX,
                    IARG_END);
            }
        }
    }

    const int64_t t1 = RawQpcNow();
    const int64_t callbackTicks = (t1 > t0) ? (t1 - t0) : 0;

    // Calibrate ns/instruction from the measured TRACE instrumentation callback cost.
    if (insCount > 0 && callbackTicks > 0 && g_qpcFreqHz > 0.0)
    {
        const double measuredNsPerIns =
            (static_cast<double>(callbackTicks) / g_qpcFreqHz) * 1e9 / static_cast<double>(insCount);
        if (measuredNsPerIns >= TOMWARE_JIT_NS_PER_INS_MIN && measuredNsPerIns <= TOMWARE_JIT_NS_PER_INS_MAX)
        {
            // EMA: slow adaptation keeps virtual clock stable across traces.
            g_jitNsPerIns = (0.90 * g_jitNsPerIns) + (0.10 * measuredNsPerIns);
            ++g_jitCalibrationSamples;
        }
    }

    const int64_t jitModelTicks = static_cast<int64_t>(
        (static_cast<double>(insCount) * g_jitNsPerIns * g_qpcFreqHz) / 1e9);
    const int64_t totalCompileTicks = callbackTicks + jitModelTicks;

    if (totalCompileTicks > 0)
    {
        AccumulateSkewTicks(totalCompileTicks);
        ModuleCounters_Skew_OnJitCompileTicks(totalCompileTicks);
    }
    ModuleCounters_Skew_SetJitCalibration(
        g_jitNsPerIns, g_qpcFreqHz, g_tracesCompiledCounter, g_jitCalibrationSamples);
}

// -----------------------------------------------------------------------------
// Image hook installation (strictly single-hooked per API)
// -----------------------------------------------------------------------------

static void PatchApiSafe(IMG img, const char* name, AFUNPTR hook, AFUNPTR* save)
{
    if (!save || *save != nullptr)
        return;
    RTN rtn = RTN_FindByName(img, name);
    if (!RTN_Valid(rtn))
        return;
    *save = RTN_Replace(rtn, hook);
}

// -----------------------------------------------------------------------------
// Anti-Sandbox Hardware Profile hooks (pinVMShield parity under -mt Temporal)
// -----------------------------------------------------------------------------
typedef WindowsAPI::BOOL(WINAPI* GlobalMemoryStatusEx_t)(WindowsAPI::LPMEMORYSTATUSEX);
typedef void(WINAPI* GetSystemInfo_t)(WindowsAPI::LPSYSTEM_INFO);

static GlobalMemoryStatusEx_t pGlobalMemoryStatusEx = nullptr;
static GetSystemInfo_t        pGetSystemInfo = nullptr;

static WindowsAPI::BOOL WINAPI Hook_GlobalMemoryStatusEx(WindowsAPI::LPMEMORYSTATUSEX lpBuffer)
{
    WindowsAPI::BOOL ok = pGlobalMemoryStatusEx ? pGlobalMemoryStatusEx(lpBuffer) : FALSE;
    if (ok && lpBuffer && g_skEnableTemporal)
    {
        static const uint64_t kMinRealisticRam = 8ULL * 1024ULL * 1024ULL * 1024ULL;
        if (lpBuffer->ullTotalPhys < kMinRealisticRam)
        {
            lpBuffer->ullTotalPhys = kMinRealisticRam;
            if (lpBuffer->ullAvailPhys < kMinRealisticRam / 2)
                lpBuffer->ullAvailPhys = kMinRealisticRam / 2;
            ModuleCounters_Taxonomy_RecordWithOrigin(
                TAX_RAM_USAGE,
                CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress()),
                false, true);
        }
    }
    return ok;
}

static void WINAPI Hook_GetSystemInfo(WindowsAPI::LPSYSTEM_INFO lpSystemInfo)
{
    if (pGetSystemInfo)
        pGetSystemInfo(lpSystemInfo);
    if (lpSystemInfo && g_skEnableTemporal && lpSystemInfo->dwNumberOfProcessors < 4)
    {
        lpSystemInfo->dwNumberOfProcessors = 4;
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_RAM_USAGE,
            CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress()),
            false, true);
    }
}

static VOID SkewMask_ImageLoad(IMG img, VOID*)
{
    if (g_skEnableOverhead)
        EnsureClockCalibration();
    const int64_t t0 = g_skEnableOverhead ? RawQpcNow() : 0;

    const std::string low = DbiRegistry_ToLowerA(IMG_Name(img).c_str());
    const bool isKernelBase = (low.find("kernelbase.dll") != std::string::npos);
    const bool isKernel32 = (low.find("kernel32.dll") != std::string::npos);
    const bool isNtdll = (low.find("ntdll.dll") != std::string::npos);
    const bool isWinmm = (low.find("winmm.dll") != std::string::npos || low.find("winmmbase.dll") != std::string::npos);
    const bool isPsapi = (low.find("psapi.dll") != std::string::npos);

    if (g_skEnableOverhead && (isKernelBase || isKernel32))
    {
        PatchApiSafe(img, "Sleep", AFUNPTR(Hook_Sleep), reinterpret_cast<AFUNPTR*>(&pSleep));
        PatchApiSafe(img, "SleepEx", AFUNPTR(Hook_SleepEx), reinterpret_cast<AFUNPTR*>(&pSleepEx));
        PatchApiSafe(img, "QueryPerformanceCounter", AFUNPTR(Hook_QPC), reinterpret_cast<AFUNPTR*>(&pQPC));
        PatchApiSafe(img, "GetTickCount", AFUNPTR(Hook_GTC), reinterpret_cast<AFUNPTR*>(&pGTC));
        PatchApiSafe(img, "GetTickCount64", AFUNPTR(Hook_GTC64), reinterpret_cast<AFUNPTR*>(&pGTC64));
        PatchApiSafe(img, "GetSystemTimePreciseAsFileTime", AFUNPTR(Hook_GSTPFT), reinterpret_cast<AFUNPTR*>(&pGSTPFT));
        PatchApiSafe(img, "GetSystemTimeAsFileTime", AFUNPTR(Hook_GSTAFT), reinterpret_cast<AFUNPTR*>(&pGSTAFT));
        PatchApiSafe(img, "QueryInterruptTimePrecise", AFUNPTR(Hook_QITP), reinterpret_cast<AFUNPTR*>(&pQITP));
        PatchApiSafe(img, "QueryUnbiasedInterruptTime", AFUNPTR(Hook_QUIT), reinterpret_cast<AFUNPTR*>(&pQUIT));
        PatchApiSafe(img, "GetProcessTimes", AFUNPTR(Hook_GetProcessTimes), reinterpret_cast<AFUNPTR*>(&pGetProcessTimes));
        PatchApiSafe(img, "GetThreadTimes", AFUNPTR(Hook_GetThreadTimes), reinterpret_cast<AFUNPTR*>(&pGetThreadTimes));
        PatchApiSafe(img, "QueryProcessCycleTime", AFUNPTR(Hook_QueryProcessCycleTime), reinterpret_cast<AFUNPTR*>(&pQueryProcessCycleTime));
        PatchApiSafe(img, "QueryThreadCycleTime", AFUNPTR(Hook_QueryThreadCycleTime), reinterpret_cast<AFUNPTR*>(&pQueryThreadCycleTime));
        PatchApiSafe(img, "LoadLibraryA", AFUNPTR(Hook_LoadLibraryA), reinterpret_cast<AFUNPTR*>(&pLoadLibraryA));
        PatchApiSafe(img, "LoadLibraryW", AFUNPTR(Hook_LoadLibraryW), reinterpret_cast<AFUNPTR*>(&pLoadLibraryW));
        PatchApiSafe(img, "LoadLibraryExA", AFUNPTR(Hook_LoadLibraryExA), reinterpret_cast<AFUNPTR*>(&pLoadLibraryExA));
        PatchApiSafe(img, "LoadLibraryExW", AFUNPTR(Hook_LoadLibraryExW), reinterpret_cast<AFUNPTR*>(&pLoadLibraryExW));
    }

    if (g_skEnableTemporal)
    {
        if (isKernelBase || isKernel32)
        {
            PatchApiSafe(img, "GlobalMemoryStatusEx", AFUNPTR(Hook_GlobalMemoryStatusEx),
                reinterpret_cast<AFUNPTR*>(&pGlobalMemoryStatusEx));
            PatchApiSafe(img, "GetSystemInfo", AFUNPTR(Hook_GetSystemInfo),
                reinterpret_cast<AFUNPTR*>(&pGetSystemInfo));
        }
        if (isKernel32)
        {
            PatchApiSafe(img, "K32GetProcessMemoryInfo", AFUNPTR(Hook_GetProcessMemoryInfo),
                reinterpret_cast<AFUNPTR*>(&pGetProcessMemoryInfo));
        }
        else if (isPsapi)
        {
            PatchApiSafe(img, "GetProcessMemoryInfo", AFUNPTR(Hook_GetProcessMemoryInfo),
                reinterpret_cast<AFUNPTR*>(&pGetProcessMemoryInfo));
        }
    }

    if (g_skEnableOverhead && isNtdll)
    {
        PatchApiSafe(img, "RtlQueryPerformanceCounter", AFUNPTR(Hook_RtlQueryPerformanceCounter),
            reinterpret_cast<AFUNPTR*>(&pRtlQueryPerformanceCounter));
    }

    if (g_skEnableOverhead && isWinmm)
    {
        PatchApiSafe(img, "timeGetTime", AFUNPTR(Hook_TimeGetTime),
            reinterpret_cast<AFUNPTR*>(&pTimeGetTime));
    }

    if (g_skEnableOverhead)
    {
        const int64_t t1 = RawQpcNow();
        if (t1 > t0)
        {
            AccumulateSkewTicks(t1 - t0);
            ModuleCounters_Skew_OnImageLoadTicks(t1 - t0);
        }
    }
}

VOID SkewMask_Init(bool enableOverhead, bool enableTemporal)
{
    g_skEnableOverhead = enableOverhead;
    g_skEnableTemporal = enableTemporal;

    if (!g_skEnableOverhead && !g_skEnableTemporal)
        return;

    if (!g_clockInit)
    {
        PIN_InitLock(&g_clockLock);
        g_delayDepthKey = PIN_CreateThreadDataKey(nullptr);
        g_clockInit = true;
    }

    IMG_AddInstrumentFunction(SkewMask_ImageLoad, 0);
    SyscallDispatcher_Register(
        SYSCALL_NT_QUERY_INFORMATION_PROCESS, nullptr, OnNtQueryInformationProcessExit);

    if (g_skEnableOverhead)
    {
        EnsureClockCalibration();
        TRACE_AddInstrumentFunction(SkewMask_OnTraceCompile, 0);

        SyscallDispatcher_Register(
            SYSCALL_NT_DELAY_EXECUTION, OnNtDelayExecutionEntry, OnNtDelayExecutionExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_QUERY_PERFORMANCE_COUNTER, nullptr, OnNtQueryPerformanceCounterExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_QUERY_SYSTEM_TIME, nullptr, OnNtQuerySystemTimeExit);
    }
}
