#include "SanitizePinEnvVars.h"
#include "CallerAttribution.h"
#include "DbiArtifactRegistry.h"
#include "SyscallDispatcher.h"
#include "TomwareLog.h"
#include "utils.h"
#include "ModuleCounters.h"

#include <cstring>
#include <cwchar>
#include <intrin.h>
#include <string>
#include <vector>

// -----------------------------------------------------------------------------
// TOMWare v2 — SanitizePinEnvVars (-de)
// Taxonomy coverage:
//   - Environment Variables (Transparency-Structural)
//   - Command-Line Arguments (Transparency-Structural)
//
// Design:
//   1) True in-place removal & compaction of PIN_* entries in the PEB
//      environment block (zero-filling reclaimed trailing space — no ZZZ_
//      fingerprint left behind).
//   2) In-place sanitization of PATH segments referencing Pin directories.
//   3) PEB CommandLine & NtQueryInformationProcess(ProcessCommandLineInformation)
//      sanitization to strip any pin.exe / -t TOMWare.dll launcher prefix.
//   4) Defense-in-depth WinAPI hooks on GetEnvironmentVariableA/W.
//   5) Zero disk footprint (no tomware-envvars.log created in target cwd).
// -----------------------------------------------------------------------------

static volatile long gRemovedTotal = 0;

static WindowsAPI::DWORD(WINAPI* pGetEnvironmentVariableA)(
    WindowsAPI::LPCSTR, WindowsAPI::LPSTR, WindowsAPI::DWORD) = nullptr;
static WindowsAPI::DWORD(WINAPI* pGetEnvironmentVariableW)(
    WindowsAPI::LPCWSTR, WindowsAPI::LPWSTR, WindowsAPI::DWORD) = nullptr;

static bool StartsWithPinW(const wchar_t* s)
{
    return s
        && (s[0] == L'P' || s[0] == L'p')
        && (s[1] == L'I' || s[1] == L'i')
        && (s[2] == L'N' || s[2] == L'n')
        && (s[3] == L'_');
}

static bool StartsWithPinA(const char* s)
{
    return s
        && (s[0] == 'P' || s[0] == 'p')
        && (s[1] == 'I' || s[1] == 'i')
        && (s[2] == 'N' || s[2] == 'n')
        && (s[3] == '_');
}

static bool IsPathEntryW(const wchar_t* s)
{
    return s
        && (s[0] == L'P' || s[0] == L'p')
        && (s[1] == L'A' || s[1] == L'a')
        && (s[2] == L'T' || s[2] == L't')
        && (s[3] == L'H' || s[3] == L'h')
        && (s[4] == L'=');
}

static bool EntryContainsPinNameCI(const wchar_t* p)
{
    for (const wchar_t* q = p; *q && *q != L'='; ++q)
    {
        if ((q[0] == L'P' || q[0] == L'p')
            && (q[1] == L'I' || q[1] == L'i')
            && (q[2] == L'N' || q[2] == L'n')
            && (q[3] == L'_' || q[3] == L'='))
            return true;
    }
    return false;
}

static std::string EnvNameAscii(const wchar_t* p)
{
    std::string name;
    for (const wchar_t* q = p; *q && *q != L'='; ++q)
    {
        const wchar_t c = *q;
        name += (c >= 32 && c < 127) ? static_cast<char>(c) : '?';
    }
    return name;
}

static bool StripPinSegmentsFromPathEntry(const std::wstring& entry, std::wstring& outEntry)
{
    if (entry.size() <= 5)
        return false;
    const std::wstring prefix = entry.substr(0, 5); // "PATH="
    const std::wstring value = entry.substr(5);

    std::wstring rebuilt;
    bool modified = false;
    size_t pos = 0;
    while (pos <= value.size())
    {
        size_t semi = value.find(L';', pos);
        std::wstring seg = (semi == std::wstring::npos)
            ? value.substr(pos)
            : value.substr(pos, semi - pos);

        if (!seg.empty() && DbiRegistry_IsHiddenPathW(seg.c_str()))
        {
            modified = true;
        }
        else if (!seg.empty())
        {
            if (!rebuilt.empty())
                rebuilt += L';';
            rebuilt += seg;
        }

        if (semi == std::wstring::npos)
            break;
        pos = semi + 1;
    }

    if (!modified)
        return false;
    outEntry = prefix + rebuilt;
    return true;
}

static int SanitizeEnvironmentBlock()
{
    PPEB peb = reinterpret_cast<PPEB>(WindowsAPI::NtCurrentTeb()->ProcessEnvironmentBlock);
    if (!peb)
    {
        ModuleCounters_Env_OnFault();
        return -1;
    }

    PRTL_USER_PROCESS_PARAMETERS pp = peb->ProcessParameters;
    if (!pp)
    {
        ModuleCounters_Env_OnFault();
        return -2;
    }

    wchar_t* env = reinterpret_cast<wchar_t*>(pp->Environment);
    if (!env)
    {
        ModuleCounters_Env_OnFault();
        return -3;
    }

    // Measure original block size (in wchar_t, including final double-NUL).
    std::vector<std::wstring> kept;
    size_t origChars = 0;
    int removed = 0;

    for (wchar_t* p = env; *p; )
    {
        const size_t len = wcslen(p) + 1;
        origChars += len;
        ModuleCounters_Env_OnExamined();

        const bool isPinVar = StartsWithPinW(p) || EntryContainsPinNameCI(p);
        if (isPinVar)
        {
            ModuleCounters_Env_OnPinFound();
            TomwareLogInfo("[SanitizePinEnvVars] Removing PEB env var: " + EnvNameAscii(p));
            ++removed;
            ModuleCounters_Env_OnSanitized();
        }
        else if (IsPathEntryW(p))
        {
            std::wstring cleaned;
            std::wstring orig(p, len - 1);
            if (StripPinSegmentsFromPathEntry(orig, cleaned) && cleaned.size() <= orig.size())
            {
                ModuleCounters_Env_OnPinFound();
                ModuleCounters_Env_OnSanitized();
                ++removed;
                kept.push_back(cleaned);
            }
            else
            {
                kept.push_back(orig);
            }
        }
        else
        {
            kept.push_back(std::wstring(p, len - 1));
        }

        p += len;
    }
    origChars += 1; // trailing NUL terminator

    if (removed == 0)
        return 0;

    // Compact remaining entries back into the original PEB environment buffer
    // and zero-fill all reclaimed bytes so raw memory scans find no PIN_* residue.
    if (!PIN_CheckWriteAccess(env) || !PIN_CheckWriteAccess(env + origChars - 1))
    {
        ModuleCounters_Env_OnFault();
        return -4;
    }

    wchar_t* dst = env;
    size_t writtenChars = 0;
    for (size_t i = 0; i < kept.size(); ++i)
    {
        const size_t entryChars = kept[i].size() + 1;
        if (writtenChars + entryChars + 1 > origChars)
            break;
        std::memcpy(dst, kept[i].c_str(), entryChars * sizeof(wchar_t));
        dst += entryChars;
        writtenChars += entryChars;
    }

    // Write final NUL and zero-wipe the reclaimed tail.
    if (writtenChars < origChars)
    {
        std::memset(dst, 0, (origChars - writtenChars) * sizeof(wchar_t));
    }

    return removed;
}

static bool SanitizeUnicodeCommandLine(UNICODE_STRING* cmdLine)
{
    if (!cmdLine || !cmdLine->Buffer || cmdLine->Length == 0)
        return false;

    const size_t chars = cmdLine->Length / sizeof(wchar_t);
    std::wstring text(chars, L'\0');
    if (PIN_SafeCopy(&text[0], cmdLine->Buffer, cmdLine->Length) != cmdLine->Length)
        return false;

    const std::wstring low = DbiRegistry_ToLowerW(text.c_str());
    const bool hasPinToken = (low.find(L"pin.exe") != std::wstring::npos)
        || (low.find(L"tomware.dll") != std::wstring::npos)
        || (low.find(L"\\pin\\") != std::wstring::npos);

    if (!hasPinToken)
        return false;

    // Strip everything up to and including " -- " when Pin launcher tokens leak into CommandLine.
    size_t sep = text.find(L" -- ");
    if (sep == std::wstring::npos)
        return false;

    std::wstring cleaned = text.substr(sep + 4);
    while (!cleaned.empty() && cleaned[0] == L' ')
        cleaned.erase(0, 1);
    if (cleaned.empty() || cleaned.size() > chars)
        return false;

    const size_t newBytes = cleaned.size() * sizeof(wchar_t);
    if (!PIN_CheckWriteAccess(cmdLine->Buffer))
        return false;

    std::memset(cmdLine->Buffer, 0, cmdLine->MaximumLength);
    std::memcpy(cmdLine->Buffer, cleaned.c_str(), newBytes);
    cmdLine->Length = static_cast<USHORT>(newBytes);
    ModuleCounters_Env_OnCmdLineSanitized();
    TomwareLogInfo("[SanitizePinEnvVars] Sanitized PEB CommandLine.");
    return true;
}

static void SanitizePebCommandLine()
{
    PPEB peb = reinterpret_cast<PPEB>(WindowsAPI::NtCurrentTeb()->ProcessEnvironmentBlock);
    if (!peb || !peb->ProcessParameters)
        return;

    SanitizeUnicodeCommandLine(&peb->ProcessParameters->CommandLine);
}

// -----------------------------------------------------------------------------
// Defense-in-depth WinAPI & Syscall guards
// -----------------------------------------------------------------------------

static WindowsAPI::DWORD WINAPI Hook_GetEnvironmentVariableA(
    WindowsAPI::LPCSTR lpName,
    WindowsAPI::LPSTR lpBuffer,
    WindowsAPI::DWORD nSize)
{
    if (lpName && StartsWithPinA(lpName))
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        ModuleCounters_Env_OnPinFound();
        ModuleCounters_Env_OnSanitized();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_ENVIRONMENT_VARIABLES, isTarget, false, true);
        WindowsAPI::SetLastError(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    }
    return pGetEnvironmentVariableA ? pGetEnvironmentVariableA(lpName, lpBuffer, nSize) : 0;
}

static WindowsAPI::DWORD WINAPI Hook_GetEnvironmentVariableW(
    WindowsAPI::LPCWSTR lpName,
    WindowsAPI::LPWSTR lpBuffer,
    WindowsAPI::DWORD nSize)
{
    if (lpName && StartsWithPinW(lpName))
    {
        const bool isTarget = CallerAttribution_IsWinApiCallerTarget(_ReturnAddress(), _AddressOfReturnAddress());
        ModuleCounters_Env_OnPinFound();
        ModuleCounters_Env_OnSanitized();
        ModuleCounters_Taxonomy_RecordWithOrigin(TAX_ENVIRONMENT_VARIABLES, isTarget, false, true);
        WindowsAPI::SetLastError(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    }
    return pGetEnvironmentVariableW ? pGetEnvironmentVariableW(lpName, lpBuffer, nSize) : 0;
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

    if (infoClass == static_cast<ULONG>(ProcessCommandLineInformation)
        && infoLen >= sizeof(UNICODE_STRING))
    {
        UNICODE_STRING* us = reinterpret_cast<UNICODE_STRING*>(infoBuf);
        if (SanitizeUnicodeCommandLine(us))
        {
            ModuleCounters_Taxonomy_RecordWithOrigin(
                TAX_COMMAND_LINE_ARGUMENTS,
                CallerAttribution_IsTargetOrigin(state->callerOrigin),
                state->isDirectSyscall,
                true);
        }
    }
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

static VOID SanitizePinEnvVars_ImageLoad(IMG img, VOID*)
{
    const std::string low = DbiRegistry_ToLowerA(IMG_Name(img).c_str());
    if (low.find("kernelbase.dll") == std::string::npos
        && low.find("kernel32.dll") == std::string::npos)
        return;

    PatchApiSafe(img, "GetEnvironmentVariableA", AFUNPTR(Hook_GetEnvironmentVariableA),
        reinterpret_cast<AFUNPTR*>(&pGetEnvironmentVariableA));
    PatchApiSafe(img, "GetEnvironmentVariableW", AFUNPTR(Hook_GetEnvironmentVariableW),
        reinterpret_cast<AFUNPTR*>(&pGetEnvironmentVariableW));
}

static VOID OnApplicationStart(VOID*)
{
    const int removed = SanitizeEnvironmentBlock();
    if (removed >= 0)
    {
        gRemovedTotal = removed;
        TomwareLogInfo("[SanitizePinEnvVars] ApplicationStart: compacted PEB environment block, removed "
            + std::to_string(removed) + " PIN entries.");
    }
    else
    {
        TomwareLogErr("[SanitizePinEnvVars] ApplicationStart: failed to sanitize environment block (code "
            + std::to_string(removed) + ").");
    }

    SanitizePebCommandLine();
}

VOID SanitizePinEnvVars_Init()
{
    PIN_AddApplicationStartFunction(OnApplicationStart, 0);
    IMG_AddInstrumentFunction(SanitizePinEnvVars_ImageLoad, 0);
    SyscallDispatcher_Register(
        SYSCALL_NT_QUERY_INFORMATION_PROCESS, nullptr, OnNtQueryInformationProcessExit);
}
