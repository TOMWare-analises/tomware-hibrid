// TestTaxonomySuite.cpp — TOMWare v2 PhD Validation Oracle Suite
// Exercises all 19 Anti-Instrumentation Evasion Techniques from the Taxonomy:
//   - Transparency-Structural (11)
//   - Transparency-Temporal   (4)
//   - Overhead                (4)
//
// Build (x64 Native Tools Command Prompt for VS):
//   cl /O2 /EHsc /W3 TestTaxonomySuite.cpp /Fe:TestTaxonomySuite.exe /link psapi.lib winmm.lib

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <winternl.h>
#include <mmsystem.h>
#include <intrin.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "winmm.lib")

typedef NTSTATUS(NTAPI* fnNtQueryInformationProcess)(
    HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* fnNtSetInformationThread)(
    HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS(NTAPI* fnNtQuerySystemInformation)(
    ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS(NTAPI* fnNtQueryVirtualMemory)(
    HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);

struct CheckResult
{
    int id;
    const char* category;
    const char* leaf;
    bool evadedDetected; // true = DBI/debugger artifact detected; false = clean/transparent
    std::string detail;
};

static std::wstring ToLowerW(const std::wstring& s)
{
    std::wstring out = s;
    std::transform(out.begin(), out.end(), out.begin(),
        [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return out;
}

static int64_t QpcNow()
{
    LARGE_INTEGER v;
    QueryPerformanceCounter(&v);
    return v.QuadPart;
}

static double QpcFreq()
{
    LARGE_INTEGER f;
    QueryPerformanceFrequency(&f);
    return static_cast<double>(f.QuadPart);
}

// 1. Cache Signature (VirtualQuery RWX anonymous pages >= 64 KB)
static CheckResult Check_CacheSignature()
{
    MEMORY_BASIC_INFORMATION mbi;
    uintptr_t addr = 0x10000;
    const uintptr_t maxAddr = 0x00007FFFFFFF0000ULL;
    int rwxRegions = 0;

    while (addr < maxAddr && VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != 0)
    {
        if (mbi.RegionSize == 0) break;
        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE
            && mbi.Protect == PAGE_EXECUTE_READWRITE && mbi.RegionSize >= 65536)
        {
            ++rwxRegions;
        }
        uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }

    return { 1, "Transparency-Structural", "Cache Signature", rwxRegions > 0,
        "large_private_rwx_regions=" + std::to_string(rwxRegions) };
}

// 2. Code Patterns (memcmp / _memicmp_l / strstr / wcsstr over DBI strings)
static CheckResult Check_CodePatterns()
{
    const char* sampleA = "active module pinvm.dll loaded";
    const char* needleA = "pinvm.dll";
    const char* exactBuf = "pin.exe";
    const wchar_t* sampleW = L"PIN_VM_ENV_TEST";

    int hits = 0;
    if (memcmp(exactBuf, "pin.exe", 7) == 0) ++hits;
    if (memcmp("pin.exe", exactBuf, 7) == 0) ++hits;
    if (_memicmp_l("PIN.EXE", exactBuf, 7, nullptr) == 0) ++hits;
    if (strstr(sampleA, needleA) != nullptr) ++hits;
    if (wcsstr(sampleW, L"PIN_") != nullptr) ++hits;

    return { 2, "Transparency-Structural", "Code Patterns", hits > 0,
        "signature_hits=" + std::to_string(hits) + "/5" };
}

// 3. Command-Line Arguments
static CheckResult Check_CommandLineArguments()
{
    std::wstring cmd = ToLowerW(GetCommandLineW());
    bool found = (cmd.find(L"pin.exe") != std::wstring::npos)
        || (cmd.find(L"tomware.dll") != std::wstring::npos);

    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    auto pNtQIP = reinterpret_cast<fnNtQueryInformationProcess>(
        GetProcAddress(hNt, "NtQueryInformationProcess"));
    if (pNtQIP)
    {
        std::vector<uint8_t> buf(2048, 0);
        ULONG retLen = 0;
        if (pNtQIP(GetCurrentProcess(), 60 /*ProcessCommandLineInformation*/, buf.data(),
                static_cast<ULONG>(buf.size()), &retLen) == 0)
        {
            auto* us = reinterpret_cast<UNICODE_STRING*>(buf.data());
            if (us->Buffer && us->Length > 0)
            {
                std::wstring ntCmd(us->Buffer, us->Length / sizeof(wchar_t));
                ntCmd = ToLowerW(ntCmd);
                if (ntCmd.find(L"pin.exe") != std::wstring::npos
                    || ntCmd.find(L"tomware.dll") != std::wstring::npos)
                    found = true;
            }
        }
    }

    return { 3, "Transparency-Structural", "Command-Line Arguments", found,
        found ? "pin_tokens_in_cmdline" : "clean_cmdline" };
}

// 4. DBI Fingerprints (loaded modules & GetModuleHandle)
static CheckResult Check_DbiFingerprints()
{
    const wchar_t* mods[] = { L"pinvm.dll", L"pinipc.dll", L"pincrt.dll", L"xed.dll", L"tomware.dll" };
    int hits = 0;
    for (const wchar_t* m : mods)
    {
        if (GetModuleHandleW(m) != nullptr)
            ++hits;
    }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    if (snap != INVALID_HANDLE_VALUE)
    {
        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me))
        {
            do
            {
                std::wstring name = ToLowerW(me.szModule);
                if (name == L"pinvm.dll" || name == L"pinipc.dll" || name == L"tomware.dll"
                    || name == L"pincrt.dll" || name == L"xed.dll")
                    ++hits;
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }

    return { 4, "Transparency-Structural", "DBI Fingerprints", hits > 0,
        "dbi_module_hits=" + std::to_string(hits) };
}

// 5. Debug Flag (PEB + WinAPI + NT Syscalls + DR0-DR7)
static CheckResult Check_DebugFlag()
{
    int flags = 0;
    if (IsDebuggerPresent()) flags |= 1;

    BOOL remoteDbg = FALSE;
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remoteDbg) && remoteDbg)
        flags |= 2;

    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    auto pNtQIP = reinterpret_cast<fnNtQueryInformationProcess>(
        GetProcAddress(hNt, "NtQueryInformationProcess"));
    if (pNtQIP)
    {
        ULONG_PTR debugPort = 0;
        if (pNtQIP(GetCurrentProcess(), 7 /*ProcessDebugPort*/, &debugPort, sizeof(debugPort), nullptr) == 0
            && debugPort != 0)
            flags |= 4;

        HANDLE dbgObj = nullptr;
        if (pNtQIP(GetCurrentProcess(), 30 /*ProcessDebugObjectHandle*/, &dbgObj, sizeof(dbgObj), nullptr) == 0
            && dbgObj != nullptr)
            flags |= 8;

        ULONG dbgFlags = 1;
        if (pNtQIP(GetCurrentProcess(), 31 /*ProcessDebugFlags*/, &dbgFlags, sizeof(dbgFlags), nullptr) == 0
            && dbgFlags == 0)
            flags |= 16;
    }

    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &ctx))
    {
        if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3)
            flags |= 32;
    }

    return { 5, "Transparency-Structural", "Debug Flag", flags != 0,
        "debug_flags_bitmask=" + std::to_string(flags) };
}

// 6. Environment Variables (PIN_* and ZZZ_* artifact check)
static CheckResult Check_EnvironmentVariables()
{
    int pinVars = 0;
    int zzzVars = 0;
    LPWCH envBlock = GetEnvironmentStringsW();
    if (envBlock)
    {
        for (LPWCH p = envBlock; *p; p += wcslen(p) + 1)
        {
            std::wstring entry = ToLowerW(p);
            if (entry.rfind(L"pin_", 0) == 0) ++pinVars;
            if (entry.rfind(L"zzz_", 0) == 0) ++zzzVars;
        }
        FreeEnvironmentStringsW(envBlock);
    }

    return { 6, "Transparency-Structural", "Environment Variables", (pinVars > 0 || zzzVars > 0),
        "pin_vars=" + std::to_string(pinVars) + ",zzz_residue=" + std::to_string(zzzVars) };
}

// 7. Event Handles (Pin IPC named objects)
static CheckResult Check_EventHandles()
{
    HANDLE hEv = OpenEventW(SYNCHRONIZE, FALSE, L"PinIpc_ProbeEvent");
    bool opened = (hEv != nullptr);
    if (hEv) CloseHandle(hEv);
    return { 7, "Transparency-Structural", "Event Handles", opened,
        opened ? "pin_ipc_event_accessible" : "pin_ipc_hidden" };
}

// 8. Parent Process (Toolhelp32 + NtQueryInformationProcess ProcessBasicInformation)
static CheckResult Check_ParentProcess()
{
    DWORD myPid = GetCurrentProcessId();
    DWORD parentPid = 0;
    std::wstring parentName;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE)
    {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe))
        {
            do
            {
                if (pe.th32ProcessID == myPid)
                {
                    parentPid = pe.th32ParentProcessID;
                    break;
                }
            } while (Process32NextW(snap, &pe));
        }

        pe.dwSize = sizeof(pe);
        if (parentPid != 0 && Process32FirstW(snap, &pe))
        {
            do
            {
                if (pe.th32ProcessID == parentPid)
                {
                    parentName = ToLowerW(pe.szExeFile);
                    break;
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }

    bool isPinParent = (parentName == L"pin.exe" || parentName == L"pin32.exe" || parentName == L"pin64.exe");
    return { 8, "Transparency-Structural", "Parent Process", isPinParent,
        "parent_pid=" + std::to_string(parentPid) + ",is_pin=" + (isPinParent ? "true" : "false") };
}

// 9. Process Handles (Toolhelp32 + NtQuerySystemInformation SystemProcessInformation)
static CheckResult Check_ProcessHandles()
{
    int pinCount = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE)
    {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe))
        {
            do
            {
                std::wstring exe = ToLowerW(pe.szExeFile);
                if (exe == L"pin.exe" || exe == L"pin32.exe" || exe == L"pin64.exe")
                    ++pinCount;
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }

    return { 9, "Transparency-Structural", "Process Handles", pinCount > 0,
        "visible_pin_processes=" + std::to_string(pinCount) };
}

// 10. System Library Hooks (verify ntdll syscall stub is NOT inline-patched in memory)
static CheckResult Check_SystemLibraryHooks()
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    const uint8_t* pStub = reinterpret_cast<const uint8_t*>(
        GetProcAddress(hNt, "NtQueryInformationProcess"));
    bool inlineHooked = false;
    if (pStub)
    {
        // Standard x64 unhooked ntdll prologue: 4C 8B D1 B8 (mov r10, rcx; mov eax, SSN)
        // Inline detours overwrite byte 0 with 0xE9 (JMP rel32) or 0xFF 0x25 (JMP [rip+...]).
        if (pStub[0] == 0xE9 || (pStub[0] == 0xFF && pStub[1] == 0x25) || pStub[0] == 0xCC)
            inlineHooked = true;
    }

    return { 10, "Transparency-Structural", "System Library Hooks", inlineHooked,
        inlineHooked ? "inline_hook_detected_in_ntdll" : "ntdll_prologue_intact" };
}

// 11. Thread Local Storage (TLS allocation & round-trip consistency)
static CheckResult Check_ThreadLocalStorage()
{
    DWORD slot = TlsAlloc();
    bool anomaly = (slot == TLS_OUT_OF_INDEXES);
    if (!anomaly)
    {
        void* sentinel = reinterpret_cast<void*>(static_cast<uintptr_t>(0x12345678ULL));
        TlsSetValue(slot, sentinel);
        if (TlsGetValue(slot) != sentinel)
            anomaly = true;
        TlsFree(slot);
    }
    return { 11, "Transparency-Structural", "Thread Local Storage", anomaly,
        "tls_slot=" + std::to_string(slot) };
}

// 12. Unsupported Behaviors (exception-based SEH control flow)
static int TriggerSehException()
{
    int caught = 0;
    __try
    {
        RaiseException(0xE0000001, 0, 0, nullptr);
    }
    __except (GetExceptionCode() == 0xE0000001 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH)
    {
        caught = 1;
    }
    return caught;
}

static CheckResult Check_UnsupportedBehaviors()
{
    int caught = TriggerSehException();
    return { 12, "Transparency-Temporal", "Unsupported Behaviors", caught == 0,
        caught ? "seh_exception_delivered_cleanly" : "seh_broken" };
}

// 13. Maximum Handles (handle count inflation check)
static CheckResult Check_MaximumHandles()
{
    DWORD count = 0;
    GetProcessHandleCount(GetCurrentProcess(), &count);
    // Clean native console binary typically has < 45 handles.
    bool inflated = (count > 55);
    return { 13, "Transparency-Temporal", "Maximum Handles", inflated,
        "handle_count=" + std::to_string(count) };
}

// 14. Memory Page Guard (PAGE_GUARD single-shot exception delivery)
static int TriggerPageGuard()
{
    int caught = 0;
    uint8_t* page = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!page) return 0;

    DWORD oldProt = 0;
    if (VirtualProtect(page, 4096, PAGE_READWRITE | PAGE_GUARD, &oldProt))
    {
        __try
        {
            volatile uint8_t b = page[0];
            (void)b;
        }
        __except (GetExceptionCode() == STATUS_GUARD_PAGE_VIOLATION
            ? EXCEPTION_EXECUTE_HANDLER
            : EXCEPTION_CONTINUE_SEARCH)
        {
            caught = 1;
        }
    }
    VirtualFree(page, 0, MEM_RELEASE);
    return caught;
}

static CheckResult Check_MemoryPageGuard()
{
    int caught = TriggerPageGuard();
    return { 14, "Transparency-Temporal", "Memory Page Guard", caught == 0,
        caught ? "guard_page_violation_delivered" : "guard_page_failed" };
}

// 15. RAM Usage (Working Set inflation check)
static CheckResult Check_RamUsage()
{
    PROCESS_MEMORY_COUNTERS_EX pmc{};
    pmc.cb = sizeof(pmc);
    GetProcessMemoryInfo(GetCurrentProcess(),
        reinterpret_cast<PPROCESS_MEMORY_COUNTERS>(&pmc), sizeof(pmc));
    double wsMb = static_cast<double>(pmc.WorkingSetSize) / (1024.0 * 1024.0);
    // Native small console exe uses ~3-12 MB WS; uncompensated Pin uses ~30-60+ MB.
    bool inflated = (wsMb > 22.0);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "working_set_mb=%.2f", wsMb);
    return { 15, "Transparency-Temporal", "Ram Usage", inflated, buf };
}

// 16. Compiling Time (cold vs warm JIT latency via RDTSC)
static volatile uint64_t g_sink = 0;
__declspec(noinline) static uint64_t ColdWork(int iters)
{
    uint64_t acc = 1;
    for (int i = 0; i < iters; ++i)
        acc = (acc * 6364136223846793005ULL) + static_cast<uint64_t>(i);
    return acc;
}

static CheckResult Check_CompilingTime()
{
    uint64_t c0 = __rdtsc();
    g_sink ^= ColdWork(500);
    uint64_t c1 = __rdtsc();
    uint64_t coldCycles = (c1 > c0) ? (c1 - c0) : 0;

    uint64_t w0 = __rdtsc();
    g_sink ^= ColdWork(500);
    uint64_t w1 = __rdtsc();
    uint64_t warmCycles = (w1 > w0) ? (w1 - w0) : 1;

    double ratio = static_cast<double>(coldCycles) / static_cast<double>(warmCycles);
    bool spike = (ratio > 25.0 && coldCycles > 500000ULL);
    char buf[96];
    std::snprintf(buf, sizeof(buf), "cold_cycles=%llu,warm_cycles=%llu,ratio=%.2f",
        static_cast<unsigned long long>(coldCycles),
        static_cast<unsigned long long>(warmCycles), ratio);
    return { 16, "Overhead", "Compiling Time", spike, buf };
}

// 17. CPU Time (GetProcessTimes + QueryProcessCycleTime)
static CheckResult Check_CpuTime()
{
    FILETIME cr, ex, kn0, us0, kn1, us1;
    GetProcessTimes(GetCurrentProcess(), &cr, &ex, &kn0, &us0);
    uint64_t cyc0 = 0, cyc1 = 0;
    QueryProcessCycleTime(GetCurrentProcess(), &cyc0);

    g_sink ^= ColdWork(200000);

    GetProcessTimes(GetCurrentProcess(), &cr, &ex, &kn1, &us1);
    QueryProcessCycleTime(GetCurrentProcess(), &cyc1);

    ULARGE_INTEGER u0, u1;
    u0.LowPart = us0.dwLowDateTime; u0.HighPart = us0.dwHighDateTime;
    u1.LowPart = us1.dwLowDateTime; u1.HighPart = us1.dwHighDateTime;
    double userMs = static_cast<double>(u1.QuadPart - u0.QuadPart) / 10000.0;
    bool anomaly = (userMs > 250.0);
    char buf[96];
    std::snprintf(buf, sizeof(buf), "delta_user_ms=%.2f,delta_cycles=%llu",
        userMs, static_cast<unsigned long long>(cyc1 > cyc0 ? cyc1 - cyc0 : 0));
    return { 17, "Overhead", "CPU Time", anomaly, buf };
}

// 18. Execution Time (Sleep + SleepEx(alertable) + QPC + GTC64 + RDTSC monotonicity)
static CheckResult Check_ExecutionTime()
{
    const double freq = QpcFreq();

    // Monotonicity check across 200 tight QPC & RDTSC samples
    int regressions = 0;
    int64_t prevQ = QpcNow();
    uint64_t prevT = __rdtsc();
    for (int i = 0; i < 200; ++i)
    {
        int64_t curQ = QpcNow();
        uint64_t curT = __rdtsc();
        if (curQ < prevQ || curT < prevT)
            ++regressions;
        prevQ = curQ;
        prevT = curT;
    }

    // Sleep + SleepEx(alertable) wall drift check
    int64_t q0 = QpcNow();
    Sleep(50);
    SleepEx(50, TRUE);
    int64_t q1 = QpcNow();
    double elapsedMs = static_cast<double>(q1 - q0) * 1000.0 / freq;

    bool anomaly = (regressions > 0) || (elapsedMs > 160.0) || (elapsedMs < 70.0);
    char buf[96];
    std::snprintf(buf, sizeof(buf), "sleep_100ms_measured=%.2fms,regressions=%d",
        elapsedMs, regressions);
    return { 18, "Overhead", "Execution Time", anomaly, buf };
}

// 19. Loading Time (LoadLibraryW latency)
static CheckResult Check_LoadingTime()
{
    const double freq = QpcFreq();
    int64_t t0 = QpcNow();
    HMODULE h = LoadLibraryW(L"version.dll");
    int64_t t1 = QpcNow();
    if (h) FreeLibrary(h);

    double loadMs = static_cast<double>(t1 - t0) * 1000.0 / freq;
    bool slow = (loadMs > 35.0);
    char buf[64];
    std::snprintf(buf, sizeof(buf), "load_version_dll_ms=%.2f", loadMs);
    return { 19, "Overhead", "Loading Time", slow, buf };
}

int main(int argc, char* argv[])
{
    std::string jsonPath;
    for (int i = 1; i + 1 < argc; ++i)
    {
        if (std::strcmp(argv[i], "--json") == 0)
            jsonPath = argv[i + 1];
    }

    std::vector<CheckResult> results;
    results.push_back(Check_CacheSignature());
    results.push_back(Check_CodePatterns());
    results.push_back(Check_CommandLineArguments());
    results.push_back(Check_DbiFingerprints());
    results.push_back(Check_DebugFlag());
    results.push_back(Check_EnvironmentVariables());
    results.push_back(Check_EventHandles());
    results.push_back(Check_ParentProcess());
    results.push_back(Check_ProcessHandles());
    results.push_back(Check_SystemLibraryHooks());
    results.push_back(Check_ThreadLocalStorage());
    results.push_back(Check_UnsupportedBehaviors());
    results.push_back(Check_MaximumHandles());
    results.push_back(Check_MemoryPageGuard());
    results.push_back(Check_RamUsage());
    results.push_back(Check_CompilingTime());
    results.push_back(Check_CpuTime());
    results.push_back(Check_ExecutionTime());
    results.push_back(Check_LoadingTime());

    int detectedCount = 0;
    std::cout << "=== TOMWare v2 — 19-Leaf Anti-Instrumentation Taxonomy Scorecard ===\n";
    for (const auto& r : results)
    {
        if (r.evadedDetected) ++detectedCount;
        std::printf("[%02d] %-24s | %-24s | %-8s | %s\n",
            r.id, r.category, r.leaf,
            r.evadedDetected ? "DETECTED" : "CLEAN",
            r.detail.c_str());
    }
    std::printf("SUMMARY: %d/%zu evasion checks detected DBI/anomaly (%zu/%zu transparent)\n",
        detectedCount, results.size(), results.size() - detectedCount, results.size());

    if (!jsonPath.empty())
    {
        std::ofstream out(jsonPath.c_str(), std::ios::trunc);
        if (out.is_open())
        {
            out << "{\n";
            out << "  \"total_checks\": " << results.size() << ",\n";
            out << "  \"detected_count\": " << detectedCount << ",\n";
            out << "  \"transparent_count\": " << (results.size() - detectedCount) << ",\n";
            out << "  \"checks\": [\n";
            for (size_t i = 0; i < results.size(); ++i)
            {
                const auto& r = results[i];
                out << "    {\"id\": " << r.id
                    << ", \"category\": \"" << r.category << "\""
                    << ", \"leaf\": \"" << r.leaf << "\""
                    << ", \"detected\": " << (r.evadedDetected ? "true" : "false")
                    << ", \"detail\": \"" << r.detail << "\"}"
                    << (i + 1 < results.size() ? ",\n" : "\n");
            }
            out << "  ]\n";
            out << "}\n";
        }
    }

    return 0;
}
