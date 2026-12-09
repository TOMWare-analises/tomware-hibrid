#include "ProcessEnumMask.h"
#include "CallerAttribution.h"
#include "DbiArtifactRegistry.h"
#include "SyscallDispatcher.h"
#include "TomwareLog.h"
#include "utils.h"
#include "ModuleCounters.h"

#include <cstddef>
#include <cstring>
#include <intrin.h>
#include <string>

static bool g_peEnableStructural = false;
static bool g_peEnableTemporal = false;

// -----------------------------------------------------------------------------
// TOMWare v2 — ProcessEnumMask (-dp)
// Taxonomy coverage:
//   - Parent Process        (Transparency-Structural)
//   - Process Handles       (Transparency-Structural)
//   - Event Handles         (Transparency-Structural)
//   - Maximum Handles       (Transparency-Temporal)
//   - DBI Fingerprints      (Transparency-Structural — processes & modules)
// -----------------------------------------------------------------------------

#ifndef GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
#define GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS 0x00000004
#endif

static WindowsAPI::BOOL(WINAPI* pProcess32First)(WindowsAPI::HANDLE, WindowsAPI::LPPROCESSENTRY32) = nullptr;
static WindowsAPI::BOOL(WINAPI* pProcess32Next)(WindowsAPI::HANDLE, WindowsAPI::LPPROCESSENTRY32) = nullptr;
static WindowsAPI::BOOL(WINAPI* pProcess32FirstW)(WindowsAPI::HANDLE, WindowsAPI::LPPROCESSENTRY32W) = nullptr;
static WindowsAPI::BOOL(WINAPI* pProcess32NextW)(WindowsAPI::HANDLE, WindowsAPI::LPPROCESSENTRY32W) = nullptr;
static WindowsAPI::BOOL(WINAPI* pModule32First)(WindowsAPI::HANDLE, WindowsAPI::LPMODULEENTRY32) = nullptr;
static WindowsAPI::BOOL(WINAPI* pModule32Next)(WindowsAPI::HANDLE, WindowsAPI::LPMODULEENTRY32) = nullptr;
static WindowsAPI::BOOL(WINAPI* pModule32FirstW)(WindowsAPI::HANDLE, WindowsAPI::LPMODULEENTRY32W) = nullptr;
static WindowsAPI::BOOL(WINAPI* pModule32NextW)(WindowsAPI::HANDLE, WindowsAPI::LPMODULEENTRY32W) = nullptr;

static WindowsAPI::HMODULE(WINAPI* pGetModuleHandleA)(WindowsAPI::LPCSTR) = nullptr;
static WindowsAPI::HMODULE(WINAPI* pGetModuleHandleW)(WindowsAPI::LPCWSTR) = nullptr;
static WindowsAPI::BOOL(WINAPI* pGetModuleHandleExA)(WindowsAPI::DWORD, WindowsAPI::LPCSTR, WindowsAPI::HMODULE*) = nullptr;
static WindowsAPI::BOOL(WINAPI* pGetModuleHandleExW)(WindowsAPI::DWORD, WindowsAPI::LPCWSTR, WindowsAPI::HMODULE*) = nullptr;

static WindowsAPI::BOOL(WINAPI* pEnumProcesses)(WindowsAPI::DWORD*, WindowsAPI::DWORD, WindowsAPI::LPDWORD) = nullptr;
static WindowsAPI::BOOL(WINAPI* pEnumProcessModules)(WindowsAPI::HANDLE, WindowsAPI::HMODULE*, WindowsAPI::DWORD, WindowsAPI::LPDWORD) = nullptr;
static WindowsAPI::BOOL(WINAPI* pEnumProcessModulesEx)(WindowsAPI::HANDLE, WindowsAPI::HMODULE*, WindowsAPI::DWORD, WindowsAPI::LPDWORD, WindowsAPI::DWORD) = nullptr;
static WindowsAPI::BOOL(WINAPI* pGetProcessHandleCount)(WindowsAPI::HANDLE, WindowsAPI::PDWORD) = nullptr;

static WindowsAPI::HANDLE(WINAPI* pOpenEventA)(WindowsAPI::DWORD, WindowsAPI::BOOL, WindowsAPI::LPCSTR) = nullptr;
static WindowsAPI::HANDLE(WINAPI* pOpenEventW)(WindowsAPI::DWORD, WindowsAPI::BOOL, WindowsAPI::LPCWSTR) = nullptr;
static WindowsAPI::HANDLE(WINAPI* pOpenMutexA)(WindowsAPI::DWORD, WindowsAPI::BOOL, WindowsAPI::LPCSTR) = nullptr;
static WindowsAPI::HANDLE(WINAPI* pOpenMutexW)(WindowsAPI::DWORD, WindowsAPI::BOOL, WindowsAPI::LPCWSTR) = nullptr;
static WindowsAPI::HANDLE(WINAPI* pOpenFileMappingA)(WindowsAPI::DWORD, WindowsAPI::BOOL, WindowsAPI::LPCSTR) = nullptr;
static WindowsAPI::HANDLE(WINAPI* pOpenFileMappingW)(WindowsAPI::DWORD, WindowsAPI::BOOL, WindowsAPI::LPCWSTR) = nullptr;

static bool SpoofParentPidInEntry(WindowsAPI::DWORD processId, WindowsAPI::DWORD& parentProcessId)
{
    const uint32_t pinPid = DbiRegistry_GetPinPid();
    const uint32_t spoofPid = DbiRegistry_GetSpoofParentPid();
    if (pinPid != 0 && spoofPid != 0 && parentProcessId == pinPid
        && processId == DbiRegistry_GetCurrentPid())
    {
        parentProcessId = spoofPid;
        ModuleCounters_ProcessEnum_OnParentSpoofed();
        return true;
    }
    return false;
}

// -----------------------------------------------------------------------------
// Toolhelp32 hooks (fixes the v1 Process32First/Module32First infinite loop bug)
// -----------------------------------------------------------------------------

static WindowsAPI::BOOL WINAPI Hook_Process32First(
    WindowsAPI::HANDLE snapshot,
    WindowsAPI::LPPROCESSENTRY32 entry)
{
    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    ModuleCounters_ProcessEnum_OnCall();
    if (!pProcess32First || !pProcess32First(snapshot, entry))
        return FALSE;

    while (true)
    {
#ifdef UNICODE
        const bool hidden = DbiRegistry_IsHiddenProcessNameW(entry->szExeFile);
#else
        const bool hidden = DbiRegistry_IsHiddenProcessNameA(entry->szExeFile);
#endif
        ModuleCounters_ProcessEnum_OnProcessExamined(hidden);
        if (hidden)
        {
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_PROCESS_HANDLES, isTarget, false, true);
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
        }
        else
        {
            if (SpoofParentPidInEntry(entry->th32ProcessID, entry->th32ParentProcessID))
                ModuleCounters_Taxonomy_RecordWithOrigin(TAX_PARENT_PROCESS, isTarget, false, true);
            return TRUE;
        }
        if (!pProcess32Next || !pProcess32Next(snapshot, entry))
            return FALSE;
    }
}

static WindowsAPI::BOOL WINAPI Hook_Process32Next(
    WindowsAPI::HANDLE snapshot,
    WindowsAPI::LPPROCESSENTRY32 entry)
{
    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    ModuleCounters_ProcessEnum_OnCall();
    while (pProcess32Next && pProcess32Next(snapshot, entry))
    {
#ifdef UNICODE
        const bool hidden = DbiRegistry_IsHiddenProcessNameW(entry->szExeFile);
#else
        const bool hidden = DbiRegistry_IsHiddenProcessNameA(entry->szExeFile);
#endif
        ModuleCounters_ProcessEnum_OnProcessExamined(hidden);
        if (hidden)
        {
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_PROCESS_HANDLES, isTarget, false, true);
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
        }
        else
        {
            if (SpoofParentPidInEntry(entry->th32ProcessID, entry->th32ParentProcessID))
                ModuleCounters_Taxonomy_RecordWithOrigin(TAX_PARENT_PROCESS, isTarget, false, true);
            return TRUE;
        }
    }
    return FALSE;
}

static WindowsAPI::BOOL WINAPI Hook_Process32FirstW(
    WindowsAPI::HANDLE snapshot,
    WindowsAPI::LPPROCESSENTRY32W entry)
{
    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    ModuleCounters_ProcessEnum_OnCall();
    if (!pProcess32FirstW || !pProcess32FirstW(snapshot, entry))
        return FALSE;

    while (true)
    {
        const bool hidden = DbiRegistry_IsHiddenProcessNameW(entry->szExeFile);
        ModuleCounters_ProcessEnum_OnProcessExamined(hidden);
        if (hidden)
        {
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_PROCESS_HANDLES, isTarget, false, true);
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
        }
        else
        {
            if (SpoofParentPidInEntry(entry->th32ProcessID, entry->th32ParentProcessID))
                ModuleCounters_Taxonomy_RecordWithOrigin(TAX_PARENT_PROCESS, isTarget, false, true);
            return TRUE;
        }
        if (!pProcess32NextW || !pProcess32NextW(snapshot, entry))
            return FALSE;
    }
}

static WindowsAPI::BOOL WINAPI Hook_Process32NextW(
    WindowsAPI::HANDLE snapshot,
    WindowsAPI::LPPROCESSENTRY32W entry)
{
    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    ModuleCounters_ProcessEnum_OnCall();
    while (pProcess32NextW && pProcess32NextW(snapshot, entry))
    {
        const bool hidden = DbiRegistry_IsHiddenProcessNameW(entry->szExeFile);
        ModuleCounters_ProcessEnum_OnProcessExamined(hidden);
        if (hidden)
        {
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_PROCESS_HANDLES, isTarget, false, true);
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
        }
        else
        {
            if (SpoofParentPidInEntry(entry->th32ProcessID, entry->th32ParentProcessID))
                ModuleCounters_Taxonomy_RecordWithOrigin(TAX_PARENT_PROCESS, isTarget, false, true);
            return TRUE;
        }
    }
    return FALSE;
}

static WindowsAPI::BOOL WINAPI Hook_Module32First(
    WindowsAPI::HANDLE snapshot,
    WindowsAPI::LPMODULEENTRY32 entry)
{
    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    ModuleCounters_ProcessEnum_OnCall();
    if (!pModule32First || !pModule32First(snapshot, entry))
        return FALSE;

    while (true)
    {
#ifdef UNICODE
        const bool hidden = DbiRegistry_IsHiddenModuleNameW(entry->szModule)
            || DbiRegistry_IsHiddenPathW(entry->szExePath);
#else
        const bool hidden = DbiRegistry_IsHiddenModuleNameA(entry->szModule)
            || DbiRegistry_IsHiddenPathA(entry->szExePath);
#endif
        ModuleCounters_ProcessEnum_OnModuleExamined(hidden);
        if (!hidden)
            return TRUE;
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
        if (!pModule32Next || !pModule32Next(snapshot, entry))
            return FALSE;
    }
}

static WindowsAPI::BOOL WINAPI Hook_Module32Next(
    WindowsAPI::HANDLE snapshot,
    WindowsAPI::LPMODULEENTRY32 entry)
{
    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    ModuleCounters_ProcessEnum_OnCall();
    while (pModule32Next && pModule32Next(snapshot, entry))
    {
#ifdef UNICODE
        const bool hidden = DbiRegistry_IsHiddenModuleNameW(entry->szModule)
            || DbiRegistry_IsHiddenPathW(entry->szExePath);
#else
        const bool hidden = DbiRegistry_IsHiddenModuleNameA(entry->szModule)
            || DbiRegistry_IsHiddenPathA(entry->szExePath);
#endif
        ModuleCounters_ProcessEnum_OnModuleExamined(hidden);
        if (!hidden)
            return TRUE;
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
    }
    return FALSE;
}

static WindowsAPI::BOOL WINAPI Hook_Module32FirstW(
    WindowsAPI::HANDLE snapshot,
    WindowsAPI::LPMODULEENTRY32W entry)
{
    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    ModuleCounters_ProcessEnum_OnCall();
    if (!pModule32FirstW || !pModule32FirstW(snapshot, entry))
        return FALSE;

    while (true)
    {
        const bool hidden = DbiRegistry_IsHiddenModuleNameW(entry->szModule)
            || DbiRegistry_IsHiddenPathW(entry->szExePath);
        ModuleCounters_ProcessEnum_OnModuleExamined(hidden);
        if (!hidden)
            return TRUE;
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
        if (!pModule32NextW || !pModule32NextW(snapshot, entry))
            return FALSE;
    }
}

static WindowsAPI::BOOL WINAPI Hook_Module32NextW(
    WindowsAPI::HANDLE snapshot,
    WindowsAPI::LPMODULEENTRY32W entry)
{
    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    ModuleCounters_ProcessEnum_OnCall();
    while (pModule32NextW && pModule32NextW(snapshot, entry))
    {
        const bool hidden = DbiRegistry_IsHiddenModuleNameW(entry->szModule)
            || DbiRegistry_IsHiddenPathW(entry->szExePath);
        ModuleCounters_ProcessEnum_OnModuleExamined(hidden);
        if (!hidden)
            return TRUE;
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
    }
    return FALSE;
}

// -----------------------------------------------------------------------------
// Module / Process / Handle / IPC WinAPI hooks
// -----------------------------------------------------------------------------

static WindowsAPI::HMODULE WINAPI Hook_GetModuleHandleA(WindowsAPI::LPCSTR moduleName)
{
    if (moduleName && DbiRegistry_IsHiddenModuleNameA(moduleName))
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        ModuleCounters_ProcessEnum_OnModuleExamined(true);
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
        TomwareLogInfo("[ProcessEnumMask] GetModuleHandleA hid: " + std::string(moduleName));
        WindowsAPI::SetLastError(ERROR_MOD_NOT_FOUND);
        return nullptr;
    }
    return pGetModuleHandleA ? pGetModuleHandleA(moduleName) : nullptr;
}

static WindowsAPI::HMODULE WINAPI Hook_GetModuleHandleW(WindowsAPI::LPCWSTR moduleName)
{
    if (moduleName && DbiRegistry_IsHiddenModuleNameW(moduleName))
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        ModuleCounters_ProcessEnum_OnModuleExamined(true);
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
        TomwareLogInfoW(L"[ProcessEnumMask] GetModuleHandleW hid: " + std::wstring(moduleName));
        WindowsAPI::SetLastError(ERROR_MOD_NOT_FOUND);
        return nullptr;
    }
    return pGetModuleHandleW ? pGetModuleHandleW(moduleName) : nullptr;
}

static WindowsAPI::BOOL WINAPI Hook_GetModuleHandleExA(
    WindowsAPI::DWORD dwFlags,
    WindowsAPI::LPCSTR lpModuleName,
    WindowsAPI::HMODULE* phModule)
{
    if (lpModuleName)
    {
        bool hidden = false;
        if ((dwFlags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) != 0)
            hidden = DbiRegistry_IsHiddenAddress(reinterpret_cast<ADDRINT>(lpModuleName));
        else
            hidden = DbiRegistry_IsHiddenModuleNameA(lpModuleName);

        if (hidden)
        {
            const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
            if (phModule && PIN_CheckWriteAccess(phModule))
                *phModule = nullptr;
            ModuleCounters_ProcessEnum_OnModuleExamined(true);
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
            WindowsAPI::SetLastError(ERROR_MOD_NOT_FOUND);
            return FALSE;
        }
    }
    return pGetModuleHandleExA ? pGetModuleHandleExA(dwFlags, lpModuleName, phModule) : FALSE;
}

static WindowsAPI::BOOL WINAPI Hook_GetModuleHandleExW(
    WindowsAPI::DWORD dwFlags,
    WindowsAPI::LPCWSTR lpModuleName,
    WindowsAPI::HMODULE* phModule)
{
    if (lpModuleName)
    {
        bool hidden = false;
        if ((dwFlags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) != 0)
            hidden = DbiRegistry_IsHiddenAddress(reinterpret_cast<ADDRINT>(lpModuleName));
        else
            hidden = DbiRegistry_IsHiddenModuleNameW(lpModuleName);

        if (hidden)
        {
            const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
            if (phModule && PIN_CheckWriteAccess(phModule))
                *phModule = nullptr;
            ModuleCounters_ProcessEnum_OnModuleExamined(true);
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
            WindowsAPI::SetLastError(ERROR_MOD_NOT_FOUND);
            return FALSE;
        }
    }
    return pGetModuleHandleExW ? pGetModuleHandleExW(dwFlags, lpModuleName, phModule) : FALSE;
}

static WindowsAPI::BOOL WINAPI Hook_EnumProcesses(
    WindowsAPI::DWORD* lpidProcess,
    WindowsAPI::DWORD cb,
    WindowsAPI::LPDWORD lpcbNeeded)
{
    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    ModuleCounters_ProcessEnum_OnCall();
    if (!pEnumProcesses || !pEnumProcesses(lpidProcess, cb, lpcbNeeded))
        return FALSE;

    const uint32_t pinPid = DbiRegistry_GetPinPid();
    if (pinPid == 0 || !lpidProcess || !lpcbNeeded)
        return TRUE;

    const WindowsAPI::DWORD count = (*lpcbNeeded < cb ? *lpcbNeeded : cb) / sizeof(WindowsAPI::DWORD);
    WindowsAPI::DWORD writeIdx = 0;
    for (WindowsAPI::DWORD i = 0; i < count; ++i)
    {
        if (lpidProcess[i] == pinPid)
        {
            ModuleCounters_ProcessEnum_OnProcessExamined(true);
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_PROCESS_HANDLES, isTarget, false, true);
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
            continue;
        }
        ModuleCounters_ProcessEnum_OnProcessExamined(false);
        lpidProcess[writeIdx++] = lpidProcess[i];
    }
    *lpcbNeeded = writeIdx * sizeof(WindowsAPI::DWORD);
    return TRUE;
}

static void FilterModuleHandleArray(
    WindowsAPI::HMODULE* lphModule,
    WindowsAPI::DWORD cb,
    WindowsAPI::LPDWORD lpcbNeeded,
    bool isTarget)
{
    if (!lphModule || !lpcbNeeded)
        return;

    const WindowsAPI::DWORD count = (*lpcbNeeded < cb ? *lpcbNeeded : cb) / sizeof(WindowsAPI::HMODULE);
    WindowsAPI::DWORD writeIdx = 0;
    for (WindowsAPI::DWORD i = 0; i < count; ++i)
    {
        const ADDRINT modAddr = reinterpret_cast<ADDRINT>(lphModule[i]);
        const bool hidden = DbiRegistry_IsHiddenAddress(modAddr);
        ModuleCounters_ProcessEnum_OnModuleExamined(hidden);
        if (hidden)
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
        else
            lphModule[writeIdx++] = lphModule[i];
    }
    *lpcbNeeded = writeIdx * sizeof(WindowsAPI::HMODULE);
}

static WindowsAPI::BOOL WINAPI Hook_EnumProcessModules(
    WindowsAPI::HANDLE hProcess,
    WindowsAPI::HMODULE* lphModule,
    WindowsAPI::DWORD cb,
    WindowsAPI::LPDWORD lpcbNeeded)
{
    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    ModuleCounters_ProcessEnum_OnCall();
    if (!pEnumProcessModules || !pEnumProcessModules(hProcess, lphModule, cb, lpcbNeeded))
        return FALSE;
    if (DbiRegistry_IsCurrentProcessHandle(hProcess))
        FilterModuleHandleArray(lphModule, cb, lpcbNeeded, isTarget);
    return TRUE;
}

static WindowsAPI::BOOL WINAPI Hook_EnumProcessModulesEx(
    WindowsAPI::HANDLE hProcess,
    WindowsAPI::HMODULE* lphModule,
    WindowsAPI::DWORD cb,
    WindowsAPI::LPDWORD lpcbNeeded,
    WindowsAPI::DWORD dwFilterFlag)
{
    const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
    ModuleCounters_ProcessEnum_OnCall();
    if (!pEnumProcessModulesEx || !pEnumProcessModulesEx(hProcess, lphModule, cb, lpcbNeeded, dwFilterFlag))
        return FALSE;
    if (DbiRegistry_IsCurrentProcessHandle(hProcess))
        FilterModuleHandleArray(lphModule, cb, lpcbNeeded, isTarget);
    return TRUE;
}

static WindowsAPI::BOOL WINAPI Hook_GetProcessHandleCount(
    WindowsAPI::HANDLE hProcess,
    WindowsAPI::PDWORD pdwHandleCount)
{
    if (!pGetProcessHandleCount || !pGetProcessHandleCount(hProcess, pdwHandleCount))
        return FALSE;

    if (pdwHandleCount && DbiRegistry_IsCurrentProcessHandle(hProcess))
    {
        uint32_t delta = DbiRegistry_GetBaselineHandleDelta();
        if (*pdwHandleCount > 24)
        {
            const uint32_t targetDelta = static_cast<uint32_t>(*pdwHandleCount) - 20;
            if (targetDelta > delta)
                delta = targetDelta;
        }
        if (delta > 0 && *pdwHandleCount > 24)
        {
            const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
            if (*pdwHandleCount > delta + 1)
                *pdwHandleCount -= delta;
            else if (*pdwHandleCount > 1)
                *pdwHandleCount = 1;
            ModuleCounters_ProcessEnum_OnHandleCountAdjusted();
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_MAXIMUM_HANDLES, isTarget, false, true);
        }
    }
    return TRUE;
}

static WindowsAPI::HANDLE WINAPI Hook_OpenEventA(
    WindowsAPI::DWORD desiredAccess, WindowsAPI::BOOL inherit, WindowsAPI::LPCSTR name)
{
    if (name && DbiRegistry_IsHiddenIpcObjectNameA(name))
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        ModuleCounters_ProcessEnum_OnEventFiltered();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_EVENT_HANDLES, isTarget, false, true);
        WindowsAPI::SetLastError(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    return pOpenEventA ? pOpenEventA(desiredAccess, inherit, name) : nullptr;
}

static WindowsAPI::HANDLE WINAPI Hook_OpenEventW(
    WindowsAPI::DWORD desiredAccess, WindowsAPI::BOOL inherit, WindowsAPI::LPCWSTR name)
{
    if (name && DbiRegistry_IsHiddenIpcObjectNameW(name))
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        ModuleCounters_ProcessEnum_OnEventFiltered();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_EVENT_HANDLES, isTarget, false, true);
        WindowsAPI::SetLastError(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    return pOpenEventW ? pOpenEventW(desiredAccess, inherit, name) : nullptr;
}

static WindowsAPI::HANDLE WINAPI Hook_OpenMutexA(
    WindowsAPI::DWORD desiredAccess, WindowsAPI::BOOL inherit, WindowsAPI::LPCSTR name)
{
    if (name && DbiRegistry_IsHiddenIpcObjectNameA(name))
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        ModuleCounters_ProcessEnum_OnEventFiltered();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_EVENT_HANDLES, isTarget, false, true);
        WindowsAPI::SetLastError(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    return pOpenMutexA ? pOpenMutexA(desiredAccess, inherit, name) : nullptr;
}

static WindowsAPI::HANDLE WINAPI Hook_OpenMutexW(
    WindowsAPI::DWORD desiredAccess, WindowsAPI::BOOL inherit, WindowsAPI::LPCWSTR name)
{
    if (name && DbiRegistry_IsHiddenIpcObjectNameW(name))
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        ModuleCounters_ProcessEnum_OnEventFiltered();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_EVENT_HANDLES, isTarget, false, true);
        WindowsAPI::SetLastError(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    return pOpenMutexW ? pOpenMutexW(desiredAccess, inherit, name) : nullptr;
}

static WindowsAPI::HANDLE WINAPI Hook_OpenFileMappingA(
    WindowsAPI::DWORD desiredAccess, WindowsAPI::BOOL inherit, WindowsAPI::LPCSTR name)
{
    if (name && DbiRegistry_IsHiddenIpcObjectNameA(name))
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        ModuleCounters_ProcessEnum_OnEventFiltered();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_EVENT_HANDLES, isTarget, false, true);
        WindowsAPI::SetLastError(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    return pOpenFileMappingA ? pOpenFileMappingA(desiredAccess, inherit, name) : nullptr;
}

static WindowsAPI::HANDLE WINAPI Hook_OpenFileMappingW(
    WindowsAPI::DWORD desiredAccess, WindowsAPI::BOOL inherit, WindowsAPI::LPCWSTR name)
{
    if (name && DbiRegistry_IsHiddenIpcObjectNameW(name))
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        ModuleCounters_ProcessEnum_OnEventFiltered();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_EVENT_HANDLES, isTarget, false, true);
        WindowsAPI::SetLastError(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    return pOpenFileMappingW ? pOpenFileMappingW(desiredAccess, inherit, name) : nullptr;
}

// -----------------------------------------------------------------------------
// Layer 3: Syscall-level interception (Parent Process, Process/Handle/Event hiding)
// -----------------------------------------------------------------------------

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

    if (g_peEnableStructural
        && infoClass == static_cast<ULONG>(ProcessBasicInformation)
        && infoLen >= sizeof(PROCESS_BASIC_INFORMATION))
    {
        PROCESS_BASIC_INFORMATION pbi;
        if (PIN_SafeCopy(&pbi, infoBuf, sizeof(pbi)) == sizeof(pbi))
        {
            const uint32_t pinPid = DbiRegistry_GetPinPid();
            const uint32_t spoofPid = DbiRegistry_GetSpoofParentPid();
            if (pinPid != 0 && spoofPid != 0
                && static_cast<uint32_t>(pbi.InheritedFromUniqueProcessId) == pinPid)
            {
                pbi.InheritedFromUniqueProcessId = static_cast<ULONG_PTR>(spoofPid);
                PIN_SafeCopy(infoBuf, &pbi, sizeof(pbi));
                ModuleCounters_ProcessEnum_OnParentSpoofed();
                ModuleCounters_Taxonomy_RecordWithOrigin(
                    TAX_PARENT_PROCESS,
                    CallerAttribution_IsTargetOrigin(state->callerOrigin),
                    state->isDirectSyscall,
                    true);
            }
        }
    }
    else if (g_peEnableTemporal
        && infoClass == static_cast<ULONG>(ProcessHandleCount)
        && infoLen >= sizeof(ULONG))
    {
        ULONG count = 0;
        if (PIN_SafeCopy(&count, infoBuf, sizeof(count)) == sizeof(count))
        {
            uint32_t delta = DbiRegistry_GetBaselineHandleDelta();
            if (delta == 0 && count > 24)
                delta = static_cast<uint32_t>(count) - 20;
            else if (count > delta + 28)
                delta = static_cast<uint32_t>(count) - 22;

            if (delta > 0)
            {
                if (count > delta + 1)
                    count -= delta;
                else if (count > 1)
                    count = 1;
                PIN_SafeCopy(infoBuf, &count, sizeof(count));
                ModuleCounters_ProcessEnum_OnHandleCountAdjusted();
                ModuleCounters_Taxonomy_RecordWithOrigin(
                    TAX_MAXIMUM_HANDLES,
                    CallerAttribution_IsTargetOrigin(static_cast<CallerOrigin>(state->callerOrigin)),
                    state->isDirectSyscall,
                    true);
            }
        }
    }
}

static bool IsSystemProcessEntryHidden(const TOMWARE_SYSTEM_PROCESS_INFORMATION* entry)
{
    const uint32_t pinPid = DbiRegistry_GetPinPid();
    const uint32_t pid = static_cast<uint32_t>(reinterpret_cast<ULONG_PTR>(entry->UniqueProcessId));
    if (pinPid != 0 && pid == pinPid)
        return true;

    if (entry->ImageName.Buffer && entry->ImageName.Length > 0 && entry->ImageName.Length < 520)
    {
        const size_t chars = entry->ImageName.Length / sizeof(wchar_t);
        std::wstring name(chars, L'\0');
        if (PIN_SafeCopy(&name[0], entry->ImageName.Buffer, entry->ImageName.Length) == entry->ImageName.Length)
        {
            if (DbiRegistry_IsHiddenProcessNameW(name.c_str()))
                return true;
        }
    }
    return false;
}

static void FilterSystemProcessInformation(void* buf, ULONG len, bool isTarget, bool isDirectSyscall)
{
    if (!buf || len < sizeof(TOMWARE_SYSTEM_PROCESS_INFORMATION))
        return;

    uint8_t* base = static_cast<uint8_t*>(buf);
    ULONG offset = 0;
    TOMWARE_SYSTEM_PROCESS_INFORMATION* prev = nullptr;

    const uint32_t curPid = DbiRegistry_GetCurrentPid();
    const uint32_t pinPid = DbiRegistry_GetPinPid();
    const uint32_t spoofPid = DbiRegistry_GetSpoofParentPid();
    const uint32_t handleDelta = DbiRegistry_GetBaselineHandleDelta();

    while (offset + sizeof(TOMWARE_SYSTEM_PROCESS_INFORMATION) <= len)
    {
        TOMWARE_SYSTEM_PROCESS_INFORMATION* cur =
            reinterpret_cast<TOMWARE_SYSTEM_PROCESS_INFORMATION*>(base + offset);

        const ULONG nextOff = cur->NextEntryOffset;
        const bool hidden = g_peEnableStructural && IsSystemProcessEntryHidden(cur);
        if (g_peEnableStructural)
            ModuleCounters_ProcessEnum_OnProcessExamined(hidden);

        if (hidden)
        {
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_PROCESS_HANDLES, isTarget, isDirectSyscall, true);
            ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, isDirectSyscall, true);
            if (prev)
            {
                if (nextOff == 0)
                    prev->NextEntryOffset = 0;
                else
                    prev->NextEntryOffset += nextOff;
            }
            else if (nextOff != 0)
            {
                // First entry is rarely pin.exe (System Idle Process is 0), but handle cleanly.
                cur->ImageName.Length = 0;
                cur->UniqueProcessId = nullptr;
            }
        }
        else
        {
            const uint32_t pid = static_cast<uint32_t>(reinterpret_cast<ULONG_PTR>(cur->UniqueProcessId));
            if (pid == curPid)
            {
                if (g_peEnableStructural)
                {
                    const uint32_t parentPid = static_cast<uint32_t>(
                        reinterpret_cast<ULONG_PTR>(cur->InheritedFromUniqueProcessId));
                    if (pinPid != 0 && spoofPid != 0 && parentPid == pinPid)
                    {
                        cur->InheritedFromUniqueProcessId =
                            reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(spoofPid));
                        ModuleCounters_ProcessEnum_OnParentSpoofed();
                        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_PARENT_PROCESS, isTarget, isDirectSyscall, true);
                    }
                }
                if (g_peEnableTemporal && handleDelta > 0)
                {
                    if (cur->HandleCount > handleDelta + 1)
                        cur->HandleCount -= handleDelta;
                    else if (cur->HandleCount > 1)
                        cur->HandleCount = 1;
                    ModuleCounters_ProcessEnum_OnHandleCountAdjusted();
                    ModuleCounters_Taxonomy_RecordWithOrigin(TAX_MAXIMUM_HANDLES, isTarget, isDirectSyscall, true);
                }
            }
            prev = cur;
        }

        if (nextOff == 0 || offset + nextOff <= offset)
            break;
        offset += nextOff;
    }
}

static void FilterSystemHandleInformation(void* buf, ULONG len, bool extended, bool isTarget, bool isDirectSyscall)
{
    const uint32_t pinPid = DbiRegistry_GetPinPid();
    if (pinPid == 0 || !buf)
        return;

    if (!extended)
    {
        if (len < sizeof(TOMWARE_SYSTEM_HANDLE_INFORMATION))
            return;
        auto* info = static_cast<TOMWARE_SYSTEM_HANDLE_INFORMATION*>(buf);
        const ULONG maxEntries = (len - sizeof(ULONG)) / sizeof(TOMWARE_SYSTEM_HANDLE_TABLE_ENTRY_INFO);
        const ULONG count = (info->NumberOfHandles < maxEntries) ? info->NumberOfHandles : maxEntries;
        ULONG writeIdx = 0;
        for (ULONG i = 0; i < count; ++i)
        {
            if (info->Handles[i].UniqueProcessId == static_cast<USHORT>(pinPid))
            {
                ModuleCounters_ProcessEnum_OnHandleFiltered();
                ModuleCounters_Taxonomy_RecordWithOrigin(TAX_PROCESS_HANDLES, isTarget, isDirectSyscall, true);
                continue;
            }
            if (writeIdx != i)
                info->Handles[writeIdx] = info->Handles[i];
            ++writeIdx;
        }
        info->NumberOfHandles = writeIdx;
    }
    else
    {
        if (len < sizeof(TOMWARE_SYSTEM_HANDLE_INFORMATION_EX))
            return;
        auto* info = static_cast<TOMWARE_SYSTEM_HANDLE_INFORMATION_EX*>(buf);
        const SIZE_T hdrSize = sizeof(ULONG_PTR) * 2;
        const SIZE_T maxEntries = (len - hdrSize) / sizeof(TOMWARE_SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX);
        const SIZE_T count = (info->NumberOfHandles < maxEntries) ? info->NumberOfHandles : maxEntries;
        SIZE_T writeIdx = 0;
        for (SIZE_T i = 0; i < count; ++i)
        {
            if (static_cast<uint32_t>(info->Handles[i].UniqueProcessId) == pinPid)
            {
                ModuleCounters_ProcessEnum_OnHandleFiltered();
                ModuleCounters_Taxonomy_RecordWithOrigin(TAX_PROCESS_HANDLES, isTarget, isDirectSyscall, true);
                continue;
            }
            if (writeIdx != i)
                info->Handles[writeIdx] = info->Handles[i];
            ++writeIdx;
        }
        info->NumberOfHandles = writeIdx;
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
    const bool isTarget = CallerAttribution_IsTargetOrigin(state->callerOrigin);

    if (infoClass == static_cast<ULONG>(SystemProcessInformation)
        || infoClass == static_cast<ULONG>(SystemExtendedProcessInformation)
        || infoClass == static_cast<ULONG>(SystemFullProcessInformation))
    {
        FilterSystemProcessInformation(buf, len, isTarget, state->isDirectSyscall);
    }
    else if (g_peEnableStructural && infoClass == static_cast<ULONG>(SystemHandleInformation))
    {
        FilterSystemHandleInformation(buf, len, false, isTarget, state->isDirectSyscall);
    }
    else if (g_peEnableStructural && infoClass == static_cast<ULONG>(SystemExtendedHandleInformation))
    {
        FilterSystemHandleInformation(buf, len, true, isTarget, state->isDirectSyscall);
    }
    else if (g_peEnableStructural && infoClass == static_cast<ULONG>(SystemFirmwareTableInformation)
        && buf && len > 16)
    {
        // Check Point / Raspberry Robin / VMProtect: RSMB/FIRM via NtQuerySystemInformation(76).
        // Layout: ProviderSignature, Action, TableID, TableBufferLength, TableBuffer[]
        uint8_t hdr[16];
        if (PIN_SafeCopy(hdr, buf, sizeof(hdr)) == sizeof(hdr))
        {
            ULONG tableLen = 0;
            std::memcpy(&tableLen, &hdr[12], sizeof(tableLen));
            const size_t payloadOff = 16;
            const size_t payloadLen = (tableLen > 0 && payloadOff + tableLen <= len)
                ? static_cast<size_t>(tableLen)
                : (len > payloadOff ? len - payloadOff : 0);
            if (payloadLen > 0)
            {
                uint8_t* payload = static_cast<uint8_t*>(buf) + payloadOff;
                if (DbiRegistry_ScrubVmFirmwareBuffer(payload, payloadLen))
                {
                    ModuleCounters_Taxonomy_RecordWithOrigin(
                        TAX_DBI_FINGERPRINTS, isTarget, state->isDirectSyscall, true);
                }
            }
        }
    }
}

static void OnNtOpenProcessEntry(
    THREADID, CONTEXT* ctxt, SYSCALL_STANDARD std, SyscallCallState* state)
{
    const uint32_t pinPid = DbiRegistry_GetPinPid();
    if (pinPid == 0)
        return;

    PTOMWARE_CLIENT_ID cid = reinterpret_cast<PTOMWARE_CLIENT_ID>(state->args[3]);
    if (!cid)
        return;

    TOMWARE_CLIENT_ID localCid;
    if (PIN_SafeCopy(&localCid, cid, sizeof(localCid)) == sizeof(localCid))
    {
        const uint32_t targetPid = static_cast<uint32_t>(
            reinterpret_cast<ULONG_PTR>(localCid.UniqueProcess));
        if (targetPid == pinPid)
        {
            state->userData[0] = 1;
            PIN_SetSyscallArgument(ctxt, std, 3, static_cast<ADDRINT>(0));
        }
    }
}

static void OnNtOpenProcessExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT)
{
    if (state->userData[0] == 1)
    {
        HANDLE* outHandle = reinterpret_cast<HANDLE*>(state->args[0]);
        if (outHandle && PIN_CheckWriteAccess(outHandle))
            *outHandle = nullptr;
        state->overrideReturn = true;
        state->forcedReturnValue = static_cast<ADDRINT>(STATUS_INVALID_CID);
        ModuleCounters_ProcessEnum_OnHandleFiltered();
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_PROCESS_HANDLES,
            CallerAttribution_IsTargetOrigin(state->callerOrigin),
            state->isDirectSyscall,
            true);
    }
}

static void OnNtOpenIpcObjectEntry(
    THREADID, CONTEXT* ctxt, SYSCALL_STANDARD std, SyscallCallState* state)
{
    POBJECT_ATTRIBUTES oa = reinterpret_cast<POBJECT_ATTRIBUTES>(state->args[2]);
    if (!oa)
        return;

    OBJECT_ATTRIBUTES localOa;
    if (PIN_SafeCopy(&localOa, oa, sizeof(localOa)) != sizeof(localOa) || !localOa.ObjectName)
        return;

    UNICODE_STRING localUs;
    if (PIN_SafeCopy(&localUs, localOa.ObjectName, sizeof(localUs)) != sizeof(localUs))
        return;
    if (!localUs.Buffer || localUs.Length == 0 || localUs.Length > 1024)
        return;

    const size_t chars = localUs.Length / sizeof(wchar_t);
    std::wstring objName(chars, L'\0');
    if (PIN_SafeCopy(&objName[0], localUs.Buffer, localUs.Length) == localUs.Length)
    {
        if (DbiRegistry_IsHiddenIpcObjectNameW(objName.c_str()))
        {
            state->userData[0] = 1;
            PIN_SetSyscallArgument(ctxt, std, 2, static_cast<ADDRINT>(0));
        }
    }
}

static void OnNtOpenIpcObjectExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT)
{
    if (state->userData[0] == 1)
    {
        HANDLE* outHandle = reinterpret_cast<HANDLE*>(state->args[0]);
        if (outHandle && PIN_CheckWriteAccess(outHandle))
            *outHandle = nullptr;
        state->overrideReturn = true;
        state->forcedReturnValue = static_cast<ADDRINT>(STATUS_OBJECT_NAME_NOT_FOUND);
        ModuleCounters_ProcessEnum_OnEventFiltered();
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_EVENT_HANDLES,
            CallerAttribution_IsTargetOrigin(state->callerOrigin),
            state->isDirectSyscall,
            true);
    }
}

// -----------------------------------------------------------------------------
// Image hook installation (kernel32 + kernelbase + psapi)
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
// Anti-VM Registry, File/Driver, and Window hooks (pinVMShield parity under -ms)
// -----------------------------------------------------------------------------
typedef WindowsAPI::LSTATUS(WINAPI* RegOpenKeyExA_t)(
    WindowsAPI::HKEY, WindowsAPI::LPCSTR, WindowsAPI::DWORD, WindowsAPI::REGSAM, WindowsAPI::PHKEY);
typedef WindowsAPI::LSTATUS(WINAPI* RegOpenKeyExW_t)(
    WindowsAPI::HKEY, WindowsAPI::LPCWSTR, WindowsAPI::DWORD, WindowsAPI::REGSAM, WindowsAPI::PHKEY);
typedef WindowsAPI::DWORD(WINAPI* GetFileAttributesA_t)(WindowsAPI::LPCSTR);
typedef WindowsAPI::DWORD(WINAPI* GetFileAttributesW_t)(WindowsAPI::LPCWSTR);
typedef WindowsAPI::HWND(WINAPI* FindWindowA_t)(WindowsAPI::LPCSTR, WindowsAPI::LPCSTR);
typedef WindowsAPI::HWND(WINAPI* FindWindowW_t)(WindowsAPI::LPCWSTR, WindowsAPI::LPCWSTR);

static RegOpenKeyExA_t      pRegOpenKeyExA = nullptr;
static RegOpenKeyExW_t      pRegOpenKeyExW = nullptr;
static GetFileAttributesA_t pGetFileAttributesA = nullptr;
static GetFileAttributesW_t pGetFileAttributesW = nullptr;
static FindWindowA_t        pFindWindowA = nullptr;
static FindWindowW_t        pFindWindowW = nullptr;


static bool IsVmWindowNameA(const char* s)
{
    if (!s) return false;
    const std::string low = DbiRegistry_ToLowerA(s);
    return low.find("vboxtraytool") != std::string::npos
        || low.find("vmwaretraywnd") != std::string::npos
        || low.find("ollydbg") != std::string::npos
        || low.find("windbgframeclass") != std::string::npos;
}

static bool IsVmWindowNameW(const wchar_t* s)
{
    if (!s) return false;
    const std::wstring low = DbiRegistry_ToLowerW(s);
    return low.find(L"vboxtraytool") != std::wstring::npos
        || low.find(L"vmwaretraywnd") != std::wstring::npos
        || low.find(L"ollydbg") != std::wstring::npos
        || low.find(L"windbgframeclass") != std::wstring::npos;
}

static WindowsAPI::LSTATUS WINAPI Hook_RegOpenKeyExA(
    WindowsAPI::HKEY hKey, WindowsAPI::LPCSTR lpSubKey, WindowsAPI::DWORD ulOptions,
    WindowsAPI::REGSAM samDesired, WindowsAPI::PHKEY phkResult)
{
    if (g_peEnableStructural && DbiRegistry_IsVmRegistryPathA(lpSubKey))
    {
        if (phkResult) *phkResult = nullptr;
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DBI_FINGERPRINTS,
            CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress()),
            false, true);
        return ERROR_FILE_NOT_FOUND;
    }
    return pRegOpenKeyExA ? pRegOpenKeyExA(hKey, lpSubKey, ulOptions, samDesired, phkResult) : ERROR_FILE_NOT_FOUND;
}

static WindowsAPI::LSTATUS WINAPI Hook_RegOpenKeyExW(
    WindowsAPI::HKEY hKey, WindowsAPI::LPCWSTR lpSubKey, WindowsAPI::DWORD ulOptions,
    WindowsAPI::REGSAM samDesired, WindowsAPI::PHKEY phkResult)
{
    if (g_peEnableStructural && DbiRegistry_IsVmRegistryPathW(lpSubKey))
    {
        if (phkResult) *phkResult = nullptr;
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DBI_FINGERPRINTS,
            CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress()),
            false, true);
        return ERROR_FILE_NOT_FOUND;
    }
    return pRegOpenKeyExW ? pRegOpenKeyExW(hKey, lpSubKey, ulOptions, samDesired, phkResult) : ERROR_FILE_NOT_FOUND;
}

static WindowsAPI::DWORD WINAPI Hook_GetFileAttributesA(WindowsAPI::LPCSTR lpFileName)
{
    if (g_peEnableStructural && DbiRegistry_IsVmArtifactFileA(lpFileName))
    {
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DBI_FINGERPRINTS,
            CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress()),
            false, true);
        WindowsAPI::SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_FILE_ATTRIBUTES;
    }
    return pGetFileAttributesA ? pGetFileAttributesA(lpFileName) : INVALID_FILE_ATTRIBUTES;
}

static WindowsAPI::DWORD WINAPI Hook_GetFileAttributesW(WindowsAPI::LPCWSTR lpFileName)
{
    if (g_peEnableStructural && DbiRegistry_IsVmArtifactFileW(lpFileName))
    {
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DBI_FINGERPRINTS,
            CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress()),
            false, true);
        WindowsAPI::SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_FILE_ATTRIBUTES;
    }
    return pGetFileAttributesW ? pGetFileAttributesW(lpFileName) : INVALID_FILE_ATTRIBUTES;
}

static WindowsAPI::HWND WINAPI Hook_FindWindowA(WindowsAPI::LPCSTR lpClassName, WindowsAPI::LPCSTR lpWindowName)
{
    if (g_peEnableStructural && (IsVmWindowNameA(lpClassName) || IsVmWindowNameA(lpWindowName)))
    {
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DBI_FINGERPRINTS,
            CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress()),
            false, true);
        WindowsAPI::SetLastError(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    return pFindWindowA ? pFindWindowA(lpClassName, lpWindowName) : nullptr;
}

static WindowsAPI::HWND WINAPI Hook_FindWindowW(WindowsAPI::LPCWSTR lpClassName, WindowsAPI::LPCWSTR lpWindowName)
{
    if (g_peEnableStructural && (IsVmWindowNameW(lpClassName) || IsVmWindowNameW(lpWindowName)))
    {
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DBI_FINGERPRINTS,
            CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress()),
            false, true);
        WindowsAPI::SetLastError(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    return pFindWindowW ? pFindWindowW(lpClassName, lpWindowName) : nullptr;
}

// Microsoft Learn: GetSystemFirmwareTable('RSMB') — scrub hypervisor vendor strings in place.
typedef WindowsAPI::UINT(WINAPI* GetSystemFirmwareTable_t)(
    WindowsAPI::DWORD, WindowsAPI::DWORD, WindowsAPI::PVOID, WindowsAPI::DWORD);
static GetSystemFirmwareTable_t pGetSystemFirmwareTable = nullptr;

static WindowsAPI::UINT WINAPI Hook_GetSystemFirmwareTable(
    WindowsAPI::DWORD provider, WindowsAPI::DWORD tableId,
    WindowsAPI::PVOID buffer, WindowsAPI::DWORD bufferSize)
{
    WindowsAPI::UINT ret = pGetSystemFirmwareTable
        ? pGetSystemFirmwareTable(provider, tableId, buffer, bufferSize)
        : 0;
    if (g_peEnableStructural && buffer && bufferSize > 0 && ret > 0 && ret <= bufferSize)
    {
        if (DbiRegistry_ScrubVmFirmwareBuffer(buffer, ret))
        {
            ModuleCounters_Taxonomy_RecordWithOrigin(
                TAX_DBI_FINGERPRINTS,
                CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress()),
                false, true);
        }
    }
    return ret;
}

// Minimal IP_ADAPTER_INFO walk (iphlpapi) — scrub guest NIC OUIs under -ms.
#ifndef TOMWARE_MAX_ADAPTER_NAME_LENGTH
#define TOMWARE_MAX_ADAPTER_NAME_LENGTH 256
#endif
#ifndef TOMWARE_MAX_ADAPTER_DESCRIPTION_LENGTH
#define TOMWARE_MAX_ADAPTER_DESCRIPTION_LENGTH 128
#endif
#ifndef TOMWARE_MAX_ADAPTER_ADDRESS_LENGTH
#define TOMWARE_MAX_ADAPTER_ADDRESS_LENGTH 8
#endif
#pragma pack(push, 8)
struct TomwareIpAdapterInfo
{
    TomwareIpAdapterInfo* Next;
    WindowsAPI::DWORD ComboIndex;
    char AdapterName[TOMWARE_MAX_ADAPTER_NAME_LENGTH + 4];
    char Description[TOMWARE_MAX_ADAPTER_DESCRIPTION_LENGTH + 4];
    WindowsAPI::UINT AddressLength;
    unsigned char Address[TOMWARE_MAX_ADAPTER_ADDRESS_LENGTH];
};
#pragma pack(pop)

typedef WindowsAPI::DWORD(WINAPI* GetAdaptersInfo_t)(void* adapterInfo, WindowsAPI::PULONG sizePointer);
static GetAdaptersInfo_t pGetAdaptersInfo = nullptr;

// Minimal IP_ADAPTER_ADDRESSES_LH prefix (iptypes.h) — Win10/11 recommended MAC query
// (Peekaboo JISA 2025 / Evasion Games ACM TOPS parity under -ms).
#pragma pack(push, 8)
struct TomwareIpAdapterAddressesPrefix
{
    WindowsAPI::ULONG Length;
    WindowsAPI::DWORD IfIndex;
    TomwareIpAdapterAddressesPrefix* Next;
    void* AdapterName;
    void* FirstUnicastAddress;
    void* FirstAnycastAddress;
    void* FirstMulticastAddress;
    void* FirstDnsServerAddress;
    void* DnsSuffix;
    void* Description;
    void* FriendlyName;
    unsigned char PhysicalAddress[TOMWARE_MAX_ADAPTER_ADDRESS_LENGTH];
    WindowsAPI::DWORD PhysicalAddressLength;
};
#pragma pack(pop)

typedef WindowsAPI::ULONG(WINAPI* GetAdaptersAddresses_t)(
    WindowsAPI::ULONG family, WindowsAPI::ULONG flags, void* reserved,
    void* adapterAddresses, WindowsAPI::PULONG sizePointer);
static GetAdaptersAddresses_t pGetAdaptersAddresses = nullptr;

static WindowsAPI::ULONG WINAPI Hook_GetAdaptersAddresses(
    WindowsAPI::ULONG family, WindowsAPI::ULONG flags, void* reserved,
    void* adapterAddresses, WindowsAPI::PULONG sizePointer)
{
    WindowsAPI::ULONG ret = pGetAdaptersAddresses
        ? pGetAdaptersAddresses(family, flags, reserved, adapterAddresses, sizePointer)
        : static_cast<WindowsAPI::ULONG>(-1);
    if (!g_peEnableStructural || ret != 0 || !adapterAddresses)
        return ret;

    bool scrubbed = false;
    TomwareIpAdapterAddressesPrefix* cur = reinterpret_cast<TomwareIpAdapterAddressesPrefix*>(adapterAddresses);
    for (int hops = 0; cur != nullptr && hops < 64; ++hops)
    {
        TomwareIpAdapterAddressesPrefix local{};
        if (PIN_SafeCopy(&local, cur, sizeof(local)) != sizeof(local))
            break;
        if (local.Length >= sizeof(TomwareIpAdapterAddressesPrefix)
            && local.PhysicalAddressLength > 0
            && local.PhysicalAddressLength <= TOMWARE_MAX_ADAPTER_ADDRESS_LENGTH
            && DbiRegistry_IsVmMacOui(local.PhysicalAddress, local.PhysicalAddressLength))
        {
            if (DbiRegistry_ScrubVmMacOui(local.PhysicalAddress, local.PhysicalAddressLength))
            {
                const size_t off = offsetof(TomwareIpAdapterAddressesPrefix, PhysicalAddress);
                PIN_SafeCopy(reinterpret_cast<unsigned char*>(cur) + off,
                    local.PhysicalAddress, local.PhysicalAddressLength);
                scrubbed = true;
            }
        }
        if (local.Next == cur)
            break;
        cur = local.Next;
    }
    if (scrubbed)
    {
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DBI_FINGERPRINTS,
            CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress()),
            false, true);
    }
    return ret;
}

static WindowsAPI::DWORD WINAPI Hook_GetAdaptersInfo(void* adapterInfo, WindowsAPI::PULONG sizePointer)
{
    WindowsAPI::DWORD ret = pGetAdaptersInfo ? pGetAdaptersInfo(adapterInfo, sizePointer) : static_cast<WindowsAPI::DWORD>(-1);
    if (!g_peEnableStructural || ret != 0 || !adapterInfo)
        return ret;

    bool scrubbed = false;
    TomwareIpAdapterInfo* cur = reinterpret_cast<TomwareIpAdapterInfo*>(adapterInfo);
    while (cur != nullptr)
    {
        TomwareIpAdapterInfo local{};
        if (PIN_SafeCopy(&local, cur, sizeof(local)) != sizeof(local))
            break;
        if (local.AddressLength > 0 && local.AddressLength <= TOMWARE_MAX_ADAPTER_ADDRESS_LENGTH
            && DbiRegistry_IsVmMacOui(local.Address, local.AddressLength))
        {
            if (DbiRegistry_ScrubVmMacOui(local.Address, local.AddressLength))
            {
                const size_t off = offsetof(TomwareIpAdapterInfo, Address);
                PIN_SafeCopy(reinterpret_cast<unsigned char*>(cur) + off,
                    local.Address, local.AddressLength);
                scrubbed = true;
            }
        }
        cur = local.Next;
    }
    if (scrubbed)
    {
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_DBI_FINGERPRINTS,
            CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress()),
            false, true);
    }
    return ret;
}

// Direct-syscall anti-VM: deny open/query when ObjectName or ValueName matches VM artifacts.
static bool ReadObjectNameW(POBJECT_ATTRIBUTES oa, std::wstring& out)
{
    if (!oa)
        return false;
    OBJECT_ATTRIBUTES localOa;
    if (PIN_SafeCopy(&localOa, oa, sizeof(localOa)) != sizeof(localOa) || !localOa.ObjectName)
        return false;
    UNICODE_STRING localUs;
    if (PIN_SafeCopy(&localUs, localOa.ObjectName, sizeof(localUs)) != sizeof(localUs))
        return false;
    if (!localUs.Buffer || localUs.Length == 0 || localUs.Length > 2048)
        return false;
    const size_t chars = localUs.Length / sizeof(wchar_t);
    out.assign(chars, L'\0');
    return PIN_SafeCopy(&out[0], localUs.Buffer, localUs.Length) == localUs.Length;
}

static void OnNtOpenVmPathEntry(
    THREADID, CONTEXT* ctxt, SYSCALL_STANDARD std, SyscallCallState* state)
{
    if (!g_peEnableStructural)
        return;
    // NtOpenKey/NtOpenKeyEx/NtCreateFile: ObjectAttributes at arg index 2
    // NtQueryAttributesFile/NtQueryFullAttributesFile: ObjectAttributes at arg index 0
    const UINT32 oaIndex = (state->id == SYSCALL_NT_QUERY_ATTRIBUTES_FILE
        || state->id == SYSCALL_NT_QUERY_FULL_ATTRIBUTES_FILE) ? 0 : 2;
    POBJECT_ATTRIBUTES oa = reinterpret_cast<POBJECT_ATTRIBUTES>(state->args[oaIndex]);
    std::wstring name;
    if (!ReadObjectNameW(oa, name))
        return;
    if (DbiRegistry_IsVmArtifactPathW(name.c_str()) || DbiRegistry_IsHiddenPathW(name.c_str()))
    {
        state->userData[0] = 1;
        PIN_SetSyscallArgument(ctxt, std, oaIndex, static_cast<ADDRINT>(0));
    }
}

static void OnNtOpenVmPathExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT)
{
    if (state->userData[0] != 1)
        return;
    if (state->id == SYSCALL_NT_OPEN_KEY || state->id == SYSCALL_NT_OPEN_KEY_EX
        || state->id == SYSCALL_NT_CREATE_FILE)
    {
        HANDLE* outHandle = reinterpret_cast<HANDLE*>(state->args[0]);
        if (outHandle && PIN_CheckWriteAccess(outHandle))
            *outHandle = nullptr;
    }
    state->overrideReturn = true;
    state->forcedReturnValue = static_cast<ADDRINT>(STATUS_OBJECT_NAME_NOT_FOUND);
    ModuleCounters_Taxonomy_RecordWithOrigin(
        TAX_DBI_FINGERPRINTS,
        CallerAttribution_IsTargetOrigin(state->callerOrigin),
        state->isDirectSyscall,
        true);
}

static void OnNtQueryValueKeyEntry(
    THREADID, CONTEXT* ctxt, SYSCALL_STANDARD std, SyscallCallState* state)
{
    if (!g_peEnableStructural)
        return;
    // NtQueryValueKey(KeyHandle, ValueName, KeyValueInformationClass, ...)
    PUNICODE_STRING valueName = reinterpret_cast<PUNICODE_STRING>(state->args[1]);
    if (!valueName)
        return;
    UNICODE_STRING localUs;
    if (PIN_SafeCopy(&localUs, valueName, sizeof(localUs)) != sizeof(localUs))
        return;
    if (!localUs.Buffer || localUs.Length == 0 || localUs.Length > 1024)
        return;
    const size_t chars = localUs.Length / sizeof(wchar_t);
    std::wstring name(chars, L'\0');
    if (PIN_SafeCopy(&name[0], localUs.Buffer, localUs.Length) != localUs.Length)
        return;
    if (DbiRegistry_IsVmArtifactPathW(name.c_str()))
    {
        state->userData[0] = 1;
        PIN_SetSyscallArgument(ctxt, std, 1, static_cast<ADDRINT>(0));
    }
}

static void OnNtQueryValueKeyExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT)
{
    if (state->userData[0] != 1)
        return;
    state->overrideReturn = true;
    state->forcedReturnValue = static_cast<ADDRINT>(STATUS_OBJECT_NAME_NOT_FOUND);
    ModuleCounters_Taxonomy_RecordWithOrigin(
        TAX_DBI_FINGERPRINTS,
        CallerAttribution_IsTargetOrigin(state->callerOrigin),
        state->isDirectSyscall,
        true);
}

static VOID ProcessEnumMask_ImageLoad(IMG img, VOID*)
{
    const std::string low = DbiRegistry_ToLowerA(IMG_Name(img).c_str());
    const bool isKernel32 = (low.find("kernel32.dll") != std::string::npos);
    const bool isKernelBase = (low.find("kernelbase.dll") != std::string::npos);
    const bool isPsapi = (low.find("psapi.dll") != std::string::npos);
    const bool isAdvapi32 = (low.find("advapi32.dll") != std::string::npos);
    const bool isUser32 = (low.find("user32.dll") != std::string::npos);
    const bool isIphlpapi = (low.find("iphlpapi.dll") != std::string::npos);

    if (!isKernel32 && !isKernelBase && !isPsapi && !isAdvapi32 && !isUser32 && !isIphlpapi)
        return;

    if (g_peEnableStructural && isIphlpapi)
    {
        PatchApiSafe(img, "GetAdaptersInfo", AFUNPTR(Hook_GetAdaptersInfo),
            reinterpret_cast<AFUNPTR*>(&pGetAdaptersInfo));
        PatchApiSafe(img, "GetAdaptersAddresses", AFUNPTR(Hook_GetAdaptersAddresses),
            reinterpret_cast<AFUNPTR*>(&pGetAdaptersAddresses));
    }

    if (g_peEnableStructural && (isAdvapi32 || isKernelBase))
    {
        PatchApiSafe(img, "RegOpenKeyExA", AFUNPTR(Hook_RegOpenKeyExA),
            reinterpret_cast<AFUNPTR*>(&pRegOpenKeyExA));
        PatchApiSafe(img, "RegOpenKeyExW", AFUNPTR(Hook_RegOpenKeyExW),
            reinterpret_cast<AFUNPTR*>(&pRegOpenKeyExW));
    }

    if (g_peEnableStructural && (isKernelBase || isKernel32))
    {
        PatchApiSafe(img, "GetFileAttributesA", AFUNPTR(Hook_GetFileAttributesA),
            reinterpret_cast<AFUNPTR*>(&pGetFileAttributesA));
        PatchApiSafe(img, "GetFileAttributesW", AFUNPTR(Hook_GetFileAttributesW),
            reinterpret_cast<AFUNPTR*>(&pGetFileAttributesW));
        PatchApiSafe(img, "GetSystemFirmwareTable", AFUNPTR(Hook_GetSystemFirmwareTable),
            reinterpret_cast<AFUNPTR*>(&pGetSystemFirmwareTable));
    }

    if (g_peEnableStructural && isUser32)
    {
        PatchApiSafe(img, "FindWindowA", AFUNPTR(Hook_FindWindowA),
            reinterpret_cast<AFUNPTR*>(&pFindWindowA));
        PatchApiSafe(img, "FindWindowW", AFUNPTR(Hook_FindWindowW),
            reinterpret_cast<AFUNPTR*>(&pFindWindowW));
    }

    if (g_peEnableStructural && isKernel32)
    {
        PatchApiSafe(img, "Process32First", AFUNPTR(Hook_Process32First),
            reinterpret_cast<AFUNPTR*>(&pProcess32First));
        PatchApiSafe(img, "Process32Next", AFUNPTR(Hook_Process32Next),
            reinterpret_cast<AFUNPTR*>(&pProcess32Next));
        PatchApiSafe(img, "Process32FirstW", AFUNPTR(Hook_Process32FirstW),
            reinterpret_cast<AFUNPTR*>(&pProcess32FirstW));
        PatchApiSafe(img, "Process32NextW", AFUNPTR(Hook_Process32NextW),
            reinterpret_cast<AFUNPTR*>(&pProcess32NextW));
        PatchApiSafe(img, "Module32First", AFUNPTR(Hook_Module32First),
            reinterpret_cast<AFUNPTR*>(&pModule32First));
        PatchApiSafe(img, "Module32Next", AFUNPTR(Hook_Module32Next),
            reinterpret_cast<AFUNPTR*>(&pModule32Next));
        PatchApiSafe(img, "Module32FirstW", AFUNPTR(Hook_Module32FirstW),
            reinterpret_cast<AFUNPTR*>(&pModule32FirstW));
        PatchApiSafe(img, "Module32NextW", AFUNPTR(Hook_Module32NextW),
            reinterpret_cast<AFUNPTR*>(&pModule32NextW));
        PatchApiSafe(img, "K32EnumProcesses", AFUNPTR(Hook_EnumProcesses),
            reinterpret_cast<AFUNPTR*>(&pEnumProcesses));
        PatchApiSafe(img, "K32EnumProcessModules", AFUNPTR(Hook_EnumProcessModules),
            reinterpret_cast<AFUNPTR*>(&pEnumProcessModules));
        PatchApiSafe(img, "K32EnumProcessModulesEx", AFUNPTR(Hook_EnumProcessModulesEx),
            reinterpret_cast<AFUNPTR*>(&pEnumProcessModulesEx));
    }

    if (isKernelBase || isKernel32)
    {
        if (g_peEnableStructural)
        {
            PatchApiSafe(img, "GetModuleHandleA", AFUNPTR(Hook_GetModuleHandleA),
                reinterpret_cast<AFUNPTR*>(&pGetModuleHandleA));
            PatchApiSafe(img, "GetModuleHandleW", AFUNPTR(Hook_GetModuleHandleW),
                reinterpret_cast<AFUNPTR*>(&pGetModuleHandleW));
            PatchApiSafe(img, "GetModuleHandleExA", AFUNPTR(Hook_GetModuleHandleExA),
                reinterpret_cast<AFUNPTR*>(&pGetModuleHandleExA));
            PatchApiSafe(img, "GetModuleHandleExW", AFUNPTR(Hook_GetModuleHandleExW),
                reinterpret_cast<AFUNPTR*>(&pGetModuleHandleExW));
            PatchApiSafe(img, "OpenEventA", AFUNPTR(Hook_OpenEventA),
                reinterpret_cast<AFUNPTR*>(&pOpenEventA));
            PatchApiSafe(img, "OpenEventW", AFUNPTR(Hook_OpenEventW),
                reinterpret_cast<AFUNPTR*>(&pOpenEventW));
            PatchApiSafe(img, "OpenMutexA", AFUNPTR(Hook_OpenMutexA),
                reinterpret_cast<AFUNPTR*>(&pOpenMutexA));
            PatchApiSafe(img, "OpenMutexW", AFUNPTR(Hook_OpenMutexW),
                reinterpret_cast<AFUNPTR*>(&pOpenMutexW));
            PatchApiSafe(img, "OpenFileMappingA", AFUNPTR(Hook_OpenFileMappingA),
                reinterpret_cast<AFUNPTR*>(&pOpenFileMappingA));
            PatchApiSafe(img, "OpenFileMappingW", AFUNPTR(Hook_OpenFileMappingW),
                reinterpret_cast<AFUNPTR*>(&pOpenFileMappingW));
        }

        if (g_peEnableTemporal)
        {
            PatchApiSafe(img, "GetProcessHandleCount", AFUNPTR(Hook_GetProcessHandleCount),
                reinterpret_cast<AFUNPTR*>(&pGetProcessHandleCount));
        }
    }

    if (g_peEnableStructural && isPsapi)
    {
        PatchApiSafe(img, "EnumProcesses", AFUNPTR(Hook_EnumProcesses),
            reinterpret_cast<AFUNPTR*>(&pEnumProcesses));
        PatchApiSafe(img, "EnumProcessModules", AFUNPTR(Hook_EnumProcessModules),
            reinterpret_cast<AFUNPTR*>(&pEnumProcessModules));
        PatchApiSafe(img, "EnumProcessModulesEx", AFUNPTR(Hook_EnumProcessModulesEx),
            reinterpret_cast<AFUNPTR*>(&pEnumProcessModulesEx));
    }
}

VOID ProcessEnumMask_Init(bool enableStructural, bool enableTemporal)
{
    g_peEnableStructural = enableStructural;
    g_peEnableTemporal = enableTemporal;

    if (!g_peEnableStructural && !g_peEnableTemporal)
        return;

    IMG_AddInstrumentFunction(ProcessEnumMask_ImageLoad, 0);

    SyscallDispatcher_Register(
        SYSCALL_NT_QUERY_INFORMATION_PROCESS, nullptr, OnNtQueryInformationProcessExit);
    SyscallDispatcher_Register(
        SYSCALL_NT_QUERY_SYSTEM_INFORMATION, nullptr, OnNtQuerySystemInformationExit);

    if (g_peEnableStructural)
    {
        SyscallDispatcher_Register(
            SYSCALL_NT_OPEN_PROCESS, OnNtOpenProcessEntry, OnNtOpenProcessExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_OPEN_EVENT, OnNtOpenIpcObjectEntry, OnNtOpenIpcObjectExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_OPEN_MUTANT, OnNtOpenIpcObjectEntry, OnNtOpenIpcObjectExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_OPEN_SECTION, OnNtOpenIpcObjectEntry, OnNtOpenIpcObjectExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_OPEN_KEY, OnNtOpenVmPathEntry, OnNtOpenVmPathExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_OPEN_KEY_EX, OnNtOpenVmPathEntry, OnNtOpenVmPathExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_CREATE_FILE, OnNtOpenVmPathEntry, OnNtOpenVmPathExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_QUERY_ATTRIBUTES_FILE, OnNtOpenVmPathEntry, OnNtOpenVmPathExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_QUERY_FULL_ATTRIBUTES_FILE, OnNtOpenVmPathEntry, OnNtOpenVmPathExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_QUERY_VALUE_KEY, OnNtQueryValueKeyEntry, OnNtQueryValueKeyExit);
    }
}
