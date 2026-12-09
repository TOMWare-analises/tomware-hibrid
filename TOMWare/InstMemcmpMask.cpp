/********************************************************************************
 *  InstMemcmpMask.cpp — TOMWare v2 Memory, Code-Cache & Pattern Countermeasure *
 *  Taxonomy coverage:                                                          *
 *    - Cache Signature        (Transparency-Structural — NtQueryVirtualMemory) *
 *    - Code Patterns          (Transparency-Structural — memcmp/str/pattern)   *
 *    - DBI Fingerprints       (Transparency-Structural — memory strings/paths) *
 *    - System Library Hooks   (Transparency-Structural — zero-patch JIT)       *
 *    - Memory Page Guard      (Transparency-Temporal   — PAGE_GUARD handling)  *
 ********************************************************************************/
#include "InstMemcmpMask.h"
#include "CallerAttribution.h"
#include "DbiArtifactRegistry.h"
#include "SyscallDispatcher.h"
#include "TomwareLog.h"
#include "ModuleCounters.h"
#include "utils.h"

static bool g_memEnableStructural = false;
static bool g_memEnableTemporal = false;

#include <cctype>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <fstream>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

struct MemcmpSignature
{
    std::string ansi;
    std::string ansiLower;
    std::wstring wide;
    std::wstring wideLower;
    size_t len;
};

static std::vector<MemcmpSignature> g_signatures;
static const size_t TOMWARE_MAX_SCAN_BYTES = 4096;
static const size_t TOMWARE_MAX_SCAN_WCHARS = 2048;

static std::wstring AnsiToWide(const std::string& text)
{
    if (text.empty())
        return std::wstring();

    const int required = WindowsAPI::MultiByteToWideChar(
        CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), nullptr, 0);
    if (required <= 0)
        return std::wstring();

    std::vector<wchar_t> buffer(static_cast<size_t>(required) + 1, L'\0');
    WindowsAPI::MultiByteToWideChar(
        CP_UTF8, 0, text.c_str(), static_cast<int>(text.size()), &buffer[0], required);
    return std::wstring(&buffer[0]);
}

static void AddSignature(const std::string& pattern)
{
    if (pattern.empty())
        return;

    const std::string lower = DbiRegistry_ToLowerA(pattern.c_str());
    for (const auto& existing : g_signatures)
    {
        if (existing.ansiLower == lower)
            return;
    }

    MemcmpSignature sig;
    sig.ansi = pattern;
    sig.ansiLower = lower;
    sig.wide = AnsiToWide(pattern);
    sig.wideLower = DbiRegistry_ToLowerW(sig.wide.c_str());
    sig.len = pattern.size();
    g_signatures.push_back(sig);
}

static void LoadDefaultSignatures()
{
    g_signatures.clear();
    AddSignature("PIN_");
    AddSignature("pin.exe");
    AddSignature("pinvm.dll");
    AddSignature("pinipc.dll");
    AddSignature("pincrt.dll");
    AddSignature("xed.dll");
    AddSignature("pintool");
    AddSignature("TOMWare");
    AddSignature("Intel(R) Pin");
    AddSignature("Pin 3.");
    AddSignature("CodeCache");
}

static bool BufferContainsAnsiSignature(const void* buf, size_t len, bool caseInsensitive)
{
    if (!buf || len == 0 || g_signatures.empty())
        return false;

    const size_t safeLen = (len > TOMWARE_MAX_SCAN_BYTES) ? TOMWARE_MAX_SCAN_BYTES : len;
    char localBuf[TOMWARE_MAX_SCAN_BYTES];
    const size_t copied = PIN_SafeCopy(localBuf, buf, safeLen);
    if (copied == 0)
        return false;

    std::string haystack(localBuf, copied);
    std::string haystackLower;
    if (caseInsensitive)
    {
        haystackLower.resize(copied);
        for (size_t i = 0; i < copied; ++i)
            haystackLower[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(localBuf[i])));
    }

    for (const auto& sig : g_signatures)
    {
        if (sig.len == 0 || copied < sig.len)
            continue;

        if (caseInsensitive)
        {
            if (haystackLower.find(sig.ansiLower) != std::string::npos)
                return true;
        }
        else
        {
            if (haystack.find(sig.ansi) != std::string::npos)
                return true;
        }
    }
    return false;
}

static bool BufferContainsWideSignature(const wchar_t* buf, size_t wlen, bool caseInsensitive)
{
    if (!buf || wlen == 0 || g_signatures.empty())
        return false;

    const size_t safeWlen = (wlen > TOMWARE_MAX_SCAN_WCHARS) ? TOMWARE_MAX_SCAN_WCHARS : wlen;
    wchar_t localBuf[TOMWARE_MAX_SCAN_WCHARS];
    const size_t bytesCopied = PIN_SafeCopy(localBuf, buf, safeWlen * sizeof(wchar_t));
    const size_t copied = bytesCopied / sizeof(wchar_t);
    if (copied == 0)
        return false;

    std::wstring haystack(localBuf, copied);
    std::wstring haystackLower;
    if (caseInsensitive)
    {
        haystackLower.resize(copied);
        for (size_t i = 0; i < copied; ++i)
            haystackLower[i] = static_cast<wchar_t>(std::towlower(localBuf[i]));
    }

    for (const auto& sig : g_signatures)
    {
        if (sig.wide.empty() || copied < sig.wide.size())
            continue;

        if (caseInsensitive)
        {
            if (haystackLower.find(sig.wideLower) != std::wstring::npos)
                return true;
        }
        else
        {
            if (haystack.find(sig.wide) != std::wstring::npos)
                return true;
        }
    }
    return false;
}

static size_t SafeStrnlenA(const char* s, size_t maxLen)
{
    if (!s || maxLen == 0)
        return 0;
    char tmp[TOMWARE_MAX_SCAN_BYTES];
    const size_t cap = (maxLen > TOMWARE_MAX_SCAN_BYTES) ? TOMWARE_MAX_SCAN_BYTES : maxLen;
    const size_t copied = PIN_SafeCopy(tmp, s, cap);
    for (size_t i = 0; i < copied; ++i)
    {
        if (tmp[i] == '\0')
            return i;
    }
    return copied;
}

static size_t SafeStrnlenW(const wchar_t* s, size_t maxLen)
{
    if (!s || maxLen == 0)
        return 0;
    wchar_t tmp[TOMWARE_MAX_SCAN_WCHARS];
    const size_t cap = (maxLen > TOMWARE_MAX_SCAN_WCHARS) ? TOMWARE_MAX_SCAN_WCHARS : maxLen;
    const size_t copied = PIN_SafeCopy(tmp, s, cap * sizeof(wchar_t)) / sizeof(wchar_t);
    for (size_t i = 0; i < copied; ++i)
    {
        if (tmp[i] == L'\0')
            return i;
    }
    return copied;
}

static bool ShouldMaskAnsiPair(const void* a, const void* b, size_t len, bool caseInsensitive)
{
    // Check BOTH operands so memcmp("pin.exe", buf, 7) and memcmp(buf, "pin.exe", 7) are both caught.
    return BufferContainsAnsiSignature(b, len, caseInsensitive)
        || BufferContainsAnsiSignature(a, len, caseInsensitive);
}

static bool ShouldMaskWidePair(const wchar_t* a, const wchar_t* b, size_t wlen, bool caseInsensitive)
{
    return BufferContainsWideSignature(b, wlen, caseInsensitive)
        || BufferContainsWideSignature(a, wlen, caseInsensitive);
}

void InstMemcmpMask_LoadSignatures(const char* path)
{
    LoadDefaultSignatures();

    if (!path || !*path)
        return;

    std::ifstream input(path);
    if (!input.is_open())
    {
        TomwareLogInfo("[InstMemcmpMask] Signature file not found: " + std::string(path));
        return;
    }

    size_t added = 0;
    std::string line;
    while (std::getline(input, line))
    {
        const size_t comment = line.find('#');
        if (comment != std::string::npos)
            line.erase(comment);

        const size_t first = line.find_first_not_of(" \t\r\n");
        if (first == std::string::npos)
            continue;
        line.erase(0, first);
        const size_t last = line.find_last_not_of(" \t\r\n");
        if (last == std::string::npos)
            continue;
        line.erase(last + 1);

        const size_t before = g_signatures.size();
        AddSignature(line);
        if (g_signatures.size() > before)
            ++added;
    }

    TomwareLogInfo("[InstMemcmpMask] Signatures loaded: "
        + std::to_string(g_signatures.size()) + " (+" + std::to_string(added) + " from " + std::string(path) + ")");
}

// -----------------------------------------------------------------------------
// Layer 2: JIT-transparent memory & string comparison wrappers
// -----------------------------------------------------------------------------

static inline void RecordMemPatternMatch(ADDRINT retIp)
{
    const bool isTarget = CallerAttribution_IsTargetOrigin(
        CallerAttribution_ClassifyAddress(retIp));
    ModuleCounters_Memcmp_OnSignatureMatched();
    ModuleCounters_Memcmp_OnModified();
    ModuleCounters_Taxonomy_RecordWithOrigin(TAX_CODE_PATTERNS, isTarget, false, true);
    ModuleCounters_Taxonomy_RecordWithOrigin(TAX_DBI_FINGERPRINTS, isTarget, false, true);
}

#define WRAP(name) static auto name

WRAP(wMemcmpA)(const void* a, const void* b, size_t n, AFUNPTR orig, ADDRINT retIp)->int
{
    ModuleCounters_Memcmp_OnIntercept();
    if (ShouldMaskAnsiPair(a, b, n, false))
    {
        RecordMemPatternMatch(retIp);
        return 1;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = int(__cdecl*)(const void*, const void*, size_t);
    return reinterpret_cast<fn>(orig)(a, b, n);
}

WRAP(wMemcmpI)(const void* a, const void* b, size_t n, AFUNPTR orig, ADDRINT retIp)->int
{
    ModuleCounters_Memcmp_OnIntercept();
    if (ShouldMaskAnsiPair(a, b, n, true))
    {
        RecordMemPatternMatch(retIp);
        return 1;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = int(__cdecl*)(const void*, const void*, size_t);
    return reinterpret_cast<fn>(orig)(a, b, n);
}

WRAP(wMemcmpIL)(const void* a, const void* b, size_t n, void* locale, AFUNPTR orig, ADDRINT retIp)->int
{
    ModuleCounters_Memcmp_OnIntercept();
    if (ShouldMaskAnsiPair(a, b, n, true))
    {
        RecordMemPatternMatch(retIp);
        return 1;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = int(__cdecl*)(const void*, const void*, size_t, void*);
    return reinterpret_cast<fn>(orig)(a, b, n, locale);
}

WRAP(wMemcmpS)(const void* a, size_t as, const void* b, size_t bs,
    int* out, AFUNPTR orig, ADDRINT retIp)->errno_t
{
    ModuleCounters_Memcmp_OnIntercept();
    const size_t checkLen = (as < bs) ? as : bs;
    if (ShouldMaskAnsiPair(a, b, checkLen, false))
    {
        RecordMemPatternMatch(retIp);
        if (out && PIN_CheckWriteAccess(out))
            *out = 1;
        return 0;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = errno_t(__cdecl*)(const void*, size_t, const void*, size_t, int*);
    return reinterpret_cast<fn>(orig)(a, as, b, bs, out);
}

WRAP(wWmemcmp)(const wchar_t* a, const wchar_t* b, size_t n, AFUNPTR orig, ADDRINT retIp)->int
{
    ModuleCounters_Memcmp_OnIntercept();
    if (ShouldMaskWidePair(a, b, n, false))
    {
        RecordMemPatternMatch(retIp);
        return 1;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = int(__cdecl*)(const wchar_t*, const wchar_t*, size_t);
    return reinterpret_cast<fn>(orig)(a, b, n);
}

WRAP(wWmemcmpS)(const wchar_t* a, size_t as, const wchar_t* b, size_t bs,
    int* out, AFUNPTR orig, ADDRINT retIp)->errno_t
{
    ModuleCounters_Memcmp_OnIntercept();
    const size_t checkLen = (as < bs) ? as : bs;
    if (ShouldMaskWidePair(a, b, checkLen, false))
    {
        RecordMemPatternMatch(retIp);
        if (out && PIN_CheckWriteAccess(out))
            *out = 1;
        return 0;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = errno_t(__cdecl*)(const wchar_t*, size_t, const wchar_t*, size_t, int*);
    return reinterpret_cast<fn>(orig)(a, as, b, bs, out);
}

WRAP(wRtlCmpMem)(const void* a, const void* b, SIZE_T n, AFUNPTR orig, ADDRINT retIp)->SIZE_T
{
    ModuleCounters_Memcmp_OnIntercept();
    if (ShouldMaskAnsiPair(a, b, static_cast<size_t>(n), false))
    {
        RecordMemPatternMatch(retIp);
        return 0;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = SIZE_T(NTAPI*)(const void*, const void*, SIZE_T);
    return reinterpret_cast<fn>(orig)(a, b, n);
}

WRAP(wRtlEqMem)(const void* a, const void* b, SIZE_T n, AFUNPTR orig, ADDRINT retIp)->WindowsAPI::BOOLEAN
{
    ModuleCounters_Memcmp_OnIntercept();
    if (ShouldMaskAnsiPair(a, b, static_cast<size_t>(n), false))
    {
        RecordMemPatternMatch(retIp);
        return FALSE;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = WindowsAPI::BOOLEAN(NTAPI*)(const void*, const void*, SIZE_T);
    return reinterpret_cast<fn>(orig)(a, b, n);
}

WRAP(wStrstr)(const char* haystack, const char* needle, AFUNPTR orig, ADDRINT retIp)->const char*
{
    ModuleCounters_Memcmp_OnIntercept();
    const size_t nlen = SafeStrnlenA(needle, 256);
    if (nlen > 0 && BufferContainsAnsiSignature(needle, nlen, true))
    {
        RecordMemPatternMatch(retIp);
        return nullptr;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = const char* (__cdecl*)(const char*, const char*);
    return reinterpret_cast<fn>(orig)(haystack, needle);
}

WRAP(wWcsstr)(const wchar_t* haystack, const wchar_t* needle, AFUNPTR orig, ADDRINT retIp)->const wchar_t*
{
    ModuleCounters_Memcmp_OnIntercept();
    const size_t nlen = SafeStrnlenW(needle, 256);
    if (nlen > 0 && BufferContainsWideSignature(needle, nlen, true))
    {
        RecordMemPatternMatch(retIp);
        return nullptr;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = const wchar_t* (__cdecl*)(const wchar_t*, const wchar_t*);
    return reinterpret_cast<fn>(orig)(haystack, needle);
}

WRAP(wStrcmp)(const char* a, const char* b, AFUNPTR orig, ADDRINT retIp)->int
{
    ModuleCounters_Memcmp_OnIntercept();
    const size_t la = SafeStrnlenA(a, 256);
    const size_t lb = SafeStrnlenA(b, 256);
    if ((la > 0 && BufferContainsAnsiSignature(a, la, false))
        || (lb > 0 && BufferContainsAnsiSignature(b, lb, false)))
    {
        RecordMemPatternMatch(retIp);
        return 1;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = int(__cdecl*)(const char*, const char*);
    return reinterpret_cast<fn>(orig)(a, b);
}

WRAP(wStricmp)(const char* a, const char* b, AFUNPTR orig, ADDRINT retIp)->int
{
    ModuleCounters_Memcmp_OnIntercept();
    const size_t la = SafeStrnlenA(a, 256);
    const size_t lb = SafeStrnlenA(b, 256);
    if ((la > 0 && BufferContainsAnsiSignature(a, la, true))
        || (lb > 0 && BufferContainsAnsiSignature(b, lb, true)))
    {
        RecordMemPatternMatch(retIp);
        return 1;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = int(__cdecl*)(const char*, const char*);
    return reinterpret_cast<fn>(orig)(a, b);
}

WRAP(wWcscmp)(const wchar_t* a, const wchar_t* b, AFUNPTR orig, ADDRINT retIp)->int
{
    ModuleCounters_Memcmp_OnIntercept();
    const size_t la = SafeStrnlenW(a, 256);
    const size_t lb = SafeStrnlenW(b, 256);
    if ((la > 0 && BufferContainsWideSignature(a, la, false))
        || (lb > 0 && BufferContainsWideSignature(b, lb, false)))
    {
        RecordMemPatternMatch(retIp);
        return 1;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = int(__cdecl*)(const wchar_t*, const wchar_t*);
    return reinterpret_cast<fn>(orig)(a, b);
}

WRAP(wWcsicmp)(const wchar_t* a, const wchar_t* b, AFUNPTR orig, ADDRINT retIp)->int
{
    ModuleCounters_Memcmp_OnIntercept();
    const size_t la = SafeStrnlenW(a, 256);
    const size_t lb = SafeStrnlenW(b, 256);
    if ((la > 0 && BufferContainsWideSignature(a, la, true))
        || (lb > 0 && BufferContainsWideSignature(b, lb, true)))
    {
        RecordMemPatternMatch(retIp);
        return 1;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = int(__cdecl*)(const wchar_t*, const wchar_t*);
    return reinterpret_cast<fn>(orig)(a, b);
}

WRAP(wRtlCompareUnicodeString)(PCUNICODE_STRING s1, PCUNICODE_STRING s2, WindowsAPI::BOOLEAN caseInsensitive, AFUNPTR orig, ADDRINT retIp)->LONG
{
    ModuleCounters_Memcmp_OnIntercept();
    UNICODE_STRING u1, u2;
    bool hit = false;
    if (s1 && PIN_SafeCopy(&u1, s1, sizeof(u1)) == sizeof(u1) && u1.Buffer && u1.Length > 0)
    {
        if (BufferContainsWideSignature(u1.Buffer, u1.Length / sizeof(wchar_t), caseInsensitive != 0))
            hit = true;
    }
    if (!hit && s2 && PIN_SafeCopy(&u2, s2, sizeof(u2)) == sizeof(u2) && u2.Buffer && u2.Length > 0)
    {
        if (BufferContainsWideSignature(u2.Buffer, u2.Length / sizeof(wchar_t), caseInsensitive != 0))
            hit = true;
    }
    if (hit)
    {
        RecordMemPatternMatch(retIp);
        return 1;
    }
    ModuleCounters_Memcmp_OnForwarded();
    using fn = LONG(NTAPI*)(PCUNICODE_STRING, PCUNICODE_STRING, WindowsAPI::BOOLEAN);
    return reinterpret_cast<fn>(orig)(s1, s2, caseInsensitive);
}

struct Hook { const char* name; AFUNPTR wrap; int argc; bool isStdcall; };
static const Hook gTable[] = {
    { "memcmp",                  (AFUNPTR)wMemcmpA,                3, false },
    { "_memcmp",                 (AFUNPTR)wMemcmpA,                3, false },
    { "__acrt_memcmp",           (AFUNPTR)wMemcmpA,                3, false },
    { "bcmp",                    (AFUNPTR)wMemcmpA,                3, false },
    { "memicmp",                 (AFUNPTR)wMemcmpI,                3, false },
    { "_memicmp",                (AFUNPTR)wMemcmpI,                3, false },
    { "_memicmp_l",              (AFUNPTR)wMemcmpIL,               4, false },
    { "memcmp_s",                (AFUNPTR)wMemcmpS,                5, false },
    { "wmemcmp",                 (AFUNPTR)wWmemcmp,                3, false },
    { "wmemcmp_s",               (AFUNPTR)wWmemcmpS,               5, false },
    { "RtlCompareMemory",        (AFUNPTR)wRtlCmpMem,              3, true  },
    { "RtlEqualMemory",          (AFUNPTR)wRtlEqMem,               3, true  },
    { "strstr",                  (AFUNPTR)wStrstr,                 2, false },
    { "wcsstr",                  (AFUNPTR)wWcsstr,                 2, false },
    { "strcmp",                  (AFUNPTR)wStrcmp,                 2, false },
    { "_stricmp",                (AFUNPTR)wStricmp,                2, false },
    { "stricmp",                 (AFUNPTR)wStricmp,                2, false },
    { "wcscmp",                  (AFUNPTR)wWcscmp,                 2, false },
    { "_wcsicmp",                (AFUNPTR)wWcsicmp,                2, false },
    { "wcsicmp",                 (AFUNPTR)wWcsicmp,                2, false },
    { "RtlCompareUnicodeString", (AFUNPTR)wRtlCompareUnicodeString,3, true  },
    { nullptr, nullptr, 0, false }
};

VOID InstMemcmpMask::InstrumentFunction(RTN rtn, VOID*)
{
    if (!RTN_Valid(rtn))
        return;

    const std::string& name = RTN_Name(rtn);
    for (const Hook* h = gTable; h->name; ++h)
    {
        if (name != h->name)
            continue;

        AFUNPTR orig = RTN_Funptr(rtn);
        if (h->argc == 2)
        {
            RTN_ReplaceSignature(rtn, h->wrap,
                IARG_FUNCARG_ENTRYPOINT_VALUE, 0,
                IARG_FUNCARG_ENTRYPOINT_VALUE, 1,
                IARG_PTR, orig,
                IARG_RETURN_IP,
                IARG_END);
        }
        else if (h->argc == 3)
        {
            if (h->isStdcall)
            {
                PROTO proto = PROTO_Allocate(
                    PIN_PARG(ADDRINT), CALLINGSTD_STDCALL, h->name,
                    PIN_PARG(ADDRINT), PIN_PARG(ADDRINT), PIN_PARG(ADDRINT),
                    PIN_PARG_END());
                RTN_ReplaceSignature(rtn, h->wrap,
                    IARG_PROTOTYPE, proto,
                    IARG_FUNCARG_ENTRYPOINT_VALUE, 0,
                    IARG_FUNCARG_ENTRYPOINT_VALUE, 1,
                    IARG_FUNCARG_ENTRYPOINT_VALUE, 2,
                    IARG_PTR, orig,
                    IARG_RETURN_IP,
                    IARG_END);
                PROTO_Free(proto);
            }
            else
            {
                RTN_ReplaceSignature(rtn, h->wrap,
                    IARG_FUNCARG_ENTRYPOINT_VALUE, 0,
                    IARG_FUNCARG_ENTRYPOINT_VALUE, 1,
                    IARG_FUNCARG_ENTRYPOINT_VALUE, 2,
                    IARG_PTR, orig,
                    IARG_RETURN_IP,
                    IARG_END);
            }
        }
        else if (h->argc == 4)
        {
            RTN_ReplaceSignature(rtn, h->wrap,
                IARG_FUNCARG_ENTRYPOINT_VALUE, 0,
                IARG_FUNCARG_ENTRYPOINT_VALUE, 1,
                IARG_FUNCARG_ENTRYPOINT_VALUE, 2,
                IARG_FUNCARG_ENTRYPOINT_VALUE, 3,
                IARG_PTR, orig,
                IARG_RETURN_IP,
                IARG_END);
        }
        else
        {
            RTN_ReplaceSignature(rtn, h->wrap,
                IARG_FUNCARG_ENTRYPOINT_VALUE, 0,
                IARG_FUNCARG_ENTRYPOINT_VALUE, 1,
                IARG_FUNCARG_ENTRYPOINT_VALUE, 2,
                IARG_FUNCARG_ENTRYPOINT_VALUE, 3,
                IARG_FUNCARG_ENTRYPOINT_VALUE, 4,
                IARG_PTR, orig,
                IARG_RETURN_IP,
                IARG_END);
        }
        return;
    }
}

// -----------------------------------------------------------------------------
// Layer 3: Syscall-level Memory Virtualization (Cache Signature & Page Guard)
// -----------------------------------------------------------------------------

static void OnNtQueryVirtualMemoryExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT retVal)
{
    if (static_cast<NTSTATUS>(retVal) != STATUS_SUCCESS)
        return;

    const WindowsAPI::HANDLE hProc = reinterpret_cast<WindowsAPI::HANDLE>(state->args[0]);
    const ADDRINT queryAddr = state->args[1];
    const ULONG memInfoClass = static_cast<ULONG>(state->args[2]);
    void* outBuf = reinterpret_cast<void*>(state->args[3]);
    const SIZE_T outLen = static_cast<SIZE_T>(state->args[4]);

    if (!DbiRegistry_IsCurrentProcessHandle(hProc) || !outBuf)
        return;

    if (memInfoClass == static_cast<ULONG>(TomwareMemoryBasicInformation)
        && outLen >= sizeof(WindowsAPI::MEMORY_BASIC_INFORMATION))
    {
        WindowsAPI::MEMORY_BASIC_INFORMATION mbi;
        if (PIN_SafeCopy(&mbi, outBuf, sizeof(mbi)) != sizeof(mbi))
            return;

        const ADDRINT baseAddr = reinterpret_cast<ADDRINT>(mbi.BaseAddress);
        const ADDRINT allocBase = reinterpret_cast<ADDRINT>(mbi.AllocationBase);

        const bool isHiddenRegion = DbiRegistry_IsHiddenAddress(queryAddr)
            || DbiRegistry_IsHiddenAddress(baseAddr)
            || (allocBase != 0 && DbiRegistry_IsHiddenAddress(allocBase));

        if (isHiddenRegion)
        {
            // Disguise Pin Code Cache & Pin/TOMWare DLL pages as unallocated free space.
            mbi.AllocationBase = nullptr;
            mbi.AllocationProtect = 0;
            mbi.State = MEM_FREE;
            mbi.Protect = PAGE_NOACCESS;
            mbi.Type = 0;
            PIN_SafeCopy(outBuf, &mbi, sizeof(mbi));
            ModuleCounters_Mem_OnVirtualQueryMasked();
            ModuleCounters_Taxonomy_RecordWithOrigin(
                TAX_CACHE_SIGNATURE,
                CallerAttribution_IsTargetOrigin(state->callerOrigin),
                state->isDirectSyscall,
                true);
        }
    }
    else if (memInfoClass == static_cast<ULONG>(TomwareMemoryMappedFilenameInformation)
        && outLen >= sizeof(UNICODE_STRING))
    {
        UNICODE_STRING us;
        if (PIN_SafeCopy(&us, outBuf, sizeof(us)) == sizeof(us)
            && us.Buffer && us.Length > 0 && us.Length < 1024)
        {
            const size_t chars = us.Length / sizeof(wchar_t);
            std::wstring path(chars, L'\0');
            if (PIN_SafeCopy(&path[0], us.Buffer, us.Length) == us.Length
                && DbiRegistry_IsHiddenPathW(path.c_str()))
            {
                std::vector<uint8_t> zeros(outLen, 0);
                PIN_SafeCopy(outBuf, &zeros[0], outLen);
                state->overrideReturn = true;
                state->forcedReturnValue = static_cast<ADDRINT>(STATUS_INVALID_ADDRESS);
                ModuleCounters_Mem_OnVirtualQueryMasked();
                ModuleCounters_Taxonomy_RecordWithOrigin(
                    TAX_CACHE_SIGNATURE,
                    CallerAttribution_IsTargetOrigin(state->callerOrigin),
                    state->isDirectSyscall,
                    true);
            }
        }
    }
}

// -----------------------------------------------------------------------------
// L8 (D'Elia SoK / BluePill / PinVMShield; Park & Park 2024 Alg. 15 & 17):
// Compact Shadow Page Table under -mt for active NX/DEP and PAGE_GUARD tracking.
// Fast path (JIT-time TRACE lookup) has zero instrumentation overhead on normal
// executable code; slow path double-checks live VirtualQuery before raising
// EXCEPTCODE_ACCESS_DENIED (FAULTY_ACCESS_EXECUTE) via PIN_RaiseException.
// -----------------------------------------------------------------------------
static PIN_LOCK g_shadowPageLock;
static bool g_shadowPageLockInit = false;
static std::unordered_map<ADDRINT, uint32_t> g_shadowPages;
static const size_t TOMWARE_SHADOW_MAX_PAGES = 65536;
static const size_t TOMWARE_SHADOW_MAX_SPAN  = 1024;

static bool ShadowIsExecutableProtect(uint32_t prot)
{
    const uint32_t base = prot & 0xFFU;
    return base == PAGE_EXECUTE
        || base == PAGE_EXECUTE_READ
        || base == PAGE_EXECUTE_READWRITE
        || base == PAGE_EXECUTE_WRITECOPY;
}

static void ShadowUpdateRange(ADDRINT baseAddr, size_t regionSize, uint32_t protect, bool erase)
{
    if (!g_shadowPageLockInit || baseAddr == 0 || regionSize == 0)
        return;

    const ADDRINT firstPage = baseAddr >> 12;
    size_t numPages = ((baseAddr + regionSize - 1) >> 12) - firstPage + 1;
    if (numPages > TOMWARE_SHADOW_MAX_SPAN)
        numPages = TOMWARE_SHADOW_MAX_SPAN;

    PIN_GetLock(&g_shadowPageLock, 1);
    if (erase)
    {
        for (size_t i = 0; i < numPages; ++i)
            g_shadowPages.erase(firstPage + i);
    }
    else
    {
        for (size_t i = 0; i < numPages; ++i)
        {
            if (g_shadowPages.size() >= TOMWARE_SHADOW_MAX_PAGES
                && g_shadowPages.find(firstPage + i) == g_shadowPages.end())
                break;
            g_shadowPages[firstPage + i] = protect;
        }
    }
    PIN_ReleaseLock(&g_shadowPageLock);
}

static void OnNtAllocateVirtualMemoryExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT retVal)
{
    if (static_cast<NTSTATUS>(retVal) != STATUS_SUCCESS)
        return;
    const WindowsAPI::HANDLE hProc = reinterpret_cast<WindowsAPI::HANDLE>(state->args[0]);
    if (!DbiRegistry_IsCurrentProcessHandle(hProc))
        return;

    ADDRINT baseAddr = 0;
    WindowsAPI::SIZE_T regionSize = 0;
    if (state->args[1] == 0 || state->args[3] == 0)
        return;
    if (PIN_SafeCopy(&baseAddr, reinterpret_cast<const void*>(state->args[1]), sizeof(baseAddr)) != sizeof(baseAddr))
        return;
    if (PIN_SafeCopy(&regionSize, reinterpret_cast<const void*>(state->args[3]), sizeof(regionSize)) != sizeof(regionSize))
        return;

    const uint32_t prot = static_cast<uint32_t>(state->args[5]);
    ShadowUpdateRange(baseAddr, static_cast<size_t>(regionSize), prot, false);
}

static void OnNtFreeVirtualMemoryExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT retVal)
{
    if (static_cast<NTSTATUS>(retVal) != STATUS_SUCCESS)
        return;
    const WindowsAPI::HANDLE hProc = reinterpret_cast<WindowsAPI::HANDLE>(state->args[0]);
    if (!DbiRegistry_IsCurrentProcessHandle(hProc))
        return;

    ADDRINT baseAddr = 0;
    WindowsAPI::SIZE_T regionSize = 0;
    if (state->args[1] == 0 || state->args[2] == 0)
        return;
    if (PIN_SafeCopy(&baseAddr, reinterpret_cast<const void*>(state->args[1]), sizeof(baseAddr)) != sizeof(baseAddr))
        return;
    PIN_SafeCopy(&regionSize, reinterpret_cast<const void*>(state->args[2]), sizeof(regionSize));
    if (regionSize == 0)
        regionSize = 4096;

    ShadowUpdateRange(baseAddr, static_cast<size_t>(regionSize), 0, true);
}

static void OnNtProtectVirtualMemoryExit(
    THREADID, CONTEXT*, SYSCALL_STANDARD, SyscallCallState* state, ADDRINT retVal)
{
    if (static_cast<NTSTATUS>(retVal) != STATUS_SUCCESS)
        return;

    const WindowsAPI::HANDLE hProc = reinterpret_cast<WindowsAPI::HANDLE>(state->args[0]);
    const ULONG newProtect = static_cast<ULONG>(state->args[3]);
    if (!DbiRegistry_IsCurrentProcessHandle(hProc))
        return;

    ADDRINT baseAddr = 0;
    WindowsAPI::SIZE_T regionSize = 0;
    if (state->args[1] != 0
        && PIN_SafeCopy(&baseAddr, reinterpret_cast<const void*>(state->args[1]), sizeof(baseAddr)) == sizeof(baseAddr))
    {
        if (state->args[2] != 0)
            PIN_SafeCopy(&regionSize, reinterpret_cast<const void*>(state->args[2]), sizeof(regionSize));
        if (regionSize == 0)
            regionSize = 4096;
        ShadowUpdateRange(baseAddr, static_cast<size_t>(regionSize), static_cast<uint32_t>(newProtect), false);
    }

    if ((newProtect & PAGE_GUARD) != 0)
    {
        ModuleCounters_Mem_OnPageGuardPreserved();
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_MEMORY_PAGE_GUARD,
            CallerAttribution_IsTargetOrigin(state->callerOrigin),
            state->isDirectSyscall || state->isIndirectSyscall,
            true);
    }
}

static VOID EnforceShadowDepOrGuard(CONTEXT* ctxt, THREADID tid, ADDRINT execAddr)
{
    if (!g_memEnableTemporal || !ctxt)
        return;

    WindowsAPI::MEMORY_BASIC_INFORMATION mbi;
    std::memset(&mbi, 0, sizeof(mbi));
    if (WindowsAPI::VirtualQuery(reinterpret_cast<WindowsAPI::LPCVOID>(execAddr), &mbi, sizeof(mbi)) == 0)
        return;

    if (mbi.State != MEM_COMMIT)
        return;

    const uint32_t liveProt = static_cast<uint32_t>(mbi.Protect);
    if (!ShadowIsExecutableProtect(liveProt) && liveProt != 0)
    {
        // Park & Park (2024) Alg. 15: Pin's JIT would otherwise execute RW/non-exec
        // memory from the RWX code cache. Enforce native Windows NX/DEP semantics.
        ModuleCounters_Mem_OnPageGuardPreserved();
        ModuleCounters_Taxonomy_RecordWithOrigin(
            TAX_MEMORY_PAGE_GUARD, true, false, true);
        EXCEPTION_INFO exInfo;
        PIN_InitAccessFaultInfo(
            &exInfo,
            EXCEPTCODE_ACCESS_DENIED,
            execAddr,
            execAddr,
            FAULTY_ACCESS_EXECUTE);
        PIN_RaiseException(ctxt, tid, &exInfo);
        return;
    }

    // Live OS says page became executable; refresh shadow entry so future hits stay clean.
    ShadowUpdateRange(execAddr & ~static_cast<ADDRINT>(0xFFF), 4096, liveProt, false);
}

static VOID OnTraceShadowPageCheck(TRACE trace, VOID*)
{
    if (!g_memEnableTemporal || !g_shadowPageLockInit)
        return;

    const ADDRINT traceAddr = TRACE_Address(trace);
    const ADDRINT pageKey = traceAddr >> 12;
    bool needsCheck = false;

    PIN_GetLock(&g_shadowPageLock, 1);
    auto it = g_shadowPages.find(pageKey);
    if (it != g_shadowPages.end())
    {
        const uint32_t prot = it->second;
        if (!ShadowIsExecutableProtect(prot) || (prot & PAGE_GUARD) != 0)
            needsCheck = true;
    }
    PIN_ReleaseLock(&g_shadowPageLock);

    if (needsCheck)
    {
        TRACE_InsertCall(
            trace,
            IPOINT_BEFORE,
            AFUNPTR(EnforceShadowDepOrGuard),
            IARG_CONTEXT,
            IARG_THREAD_ID,
            IARG_ADDR_VAL,
            traceAddr,
            IARG_END);
    }
}

void InstMemcmpMask_Init(bool enableStructural, bool enableTemporal)
{
    g_memEnableStructural = enableStructural;
    g_memEnableTemporal = enableTemporal;

    if (g_memEnableStructural)
    {
        // Record zero-patch JIT architectural guarantee for System Library Hooks telemetry.
        ModuleCounters_Taxonomy_Record(TAX_SYSTEM_LIBRARY_HOOKS, true);

        SyscallDispatcher_Register(
            SYSCALL_NT_QUERY_VIRTUAL_MEMORY, nullptr, OnNtQueryVirtualMemoryExit);
    }

    if (g_memEnableTemporal)
    {
        if (!g_shadowPageLockInit)
        {
            PIN_InitLock(&g_shadowPageLock);
            g_shadowPageLockInit = true;
        }
        SyscallDispatcher_Register(
            SYSCALL_NT_ALLOCATE_VIRTUAL_MEMORY, nullptr, OnNtAllocateVirtualMemoryExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_PROTECT_VIRTUAL_MEMORY, nullptr, OnNtProtectVirtualMemoryExit);
        SyscallDispatcher_Register(
            SYSCALL_NT_FREE_VIRTUAL_MEMORY, nullptr, OnNtFreeVirtualMemoryExit);
        TRACE_AddInstrumentFunction(OnTraceShadowPageCheck, nullptr);
    }
}
