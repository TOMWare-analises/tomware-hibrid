#include "DbiArtifactRegistry.h"
#include "TomwareLog.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <vector>

struct HiddenRegion
{
    ADDRINT start;
    ADDRINT end;
    bool isCodeCache;
};

static PIN_LOCK g_regLock;
static bool g_initialized = false;
static bool g_baselinesCaptured = false;

static uint32_t g_currentPid = 0;
static uint32_t g_pinPid = 0;
static uint32_t g_spoofParentPid = 0;

static uint32_t g_baselineHandleDelta = 0;
static SIZE_T g_baselineRamDeltaBytes = 0;

static std::vector<HiddenRegion> g_hiddenRegions;

std::string DbiRegistry_ToLowerA(const char* value)
{
    if (!value)
        return std::string();
    std::string out(value);
    std::transform(out.begin(), out.end(), out.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

std::wstring DbiRegistry_ToLowerW(const wchar_t* value)
{
    if (!value)
        return std::wstring();
    std::wstring out(value);
    std::transform(out.begin(), out.end(), out.begin(),
        [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return out;
}

std::string DbiRegistry_BaseNameA(const char* path)
{
    if (!path || !*path)
        return std::string();
    const char* slash = std::strrchr(path, '\\');
    const char* fslash = std::strrchr(path, '/');
    if (fslash && (!slash || fslash > slash))
        slash = fslash;
    return slash ? std::string(slash + 1) : std::string(path);
}

std::wstring DbiRegistry_BaseNameW(const wchar_t* path)
{
    if (!path || !*path)
        return std::wstring();
    const wchar_t* slash = wcsrchr(path, L'\\');
    const wchar_t* fslash = wcsrchr(path, L'/');
    if (fslash && (!slash || fslash > slash))
        slash = fslash;
    return slash ? std::wstring(slash + 1) : std::wstring(path);
}

bool DbiRegistry_IsHiddenProcessNameA(const char* exeFile)
{
    const std::string base = DbiRegistry_ToLowerA(DbiRegistry_BaseNameA(exeFile).c_str());
    return base == "pin.exe"
        || base == "pin32.exe"
        || base == "pin64.exe"
        || base == "vboxservice.exe"
        || base == "vboxtray.exe"
        || base == "vmtoolsd.exe"
        || base == "vmwaretray.exe"
        || base == "vmwareuser.exe"
        || base == "vmsrvc.exe"
        || base == "qemu-ga.exe"
        || base == "wireshark.exe"
        || base == "procmon.exe"
        || base == "procmon64.exe"
        || base == "x64dbg.exe"
        || base == "x32dbg.exe"
        || base == "ollydbg.exe"
        || base == "ida.exe"
        || base == "ida64.exe";
}

bool DbiRegistry_IsHiddenProcessNameW(const wchar_t* exeFile)
{
    const std::wstring base = DbiRegistry_ToLowerW(DbiRegistry_BaseNameW(exeFile).c_str());
    return base == L"pin.exe"
        || base == L"pin32.exe"
        || base == L"pin64.exe"
        || base == L"vboxservice.exe"
        || base == L"vboxtray.exe"
        || base == L"vmtoolsd.exe"
        || base == L"vmwaretray.exe"
        || base == L"vmwareuser.exe"
        || base == L"vmsrvc.exe"
        || base == L"qemu-ga.exe"
        || base == L"wireshark.exe"
        || base == L"procmon.exe"
        || base == L"procmon64.exe"
        || base == L"x64dbg.exe"
        || base == L"x32dbg.exe"
        || base == L"ollydbg.exe"
        || base == L"ida.exe"
        || base == L"ida64.exe";
}

bool DbiRegistry_IsHiddenModuleNameA(const char* moduleName)
{
    const std::string base = DbiRegistry_ToLowerA(DbiRegistry_BaseNameA(moduleName).c_str());
    return base == "pinvm.dll"
        || base == "pinipc.dll"
        || base == "pin.dll"
        || base == "pincrt.dll"
        || base == "xed.dll"
        || base == "tomware.dll"
        || base == "tomware32.dll"
        || base == "emptypintool.dll"
        || base == "fidelityprobe.dll"
        || base == "pin.exe";
}

bool DbiRegistry_IsHiddenModuleNameW(const wchar_t* moduleName)
{
    const std::wstring base = DbiRegistry_ToLowerW(DbiRegistry_BaseNameW(moduleName).c_str());
    return base == L"pinvm.dll"
        || base == L"pinipc.dll"
        || base == L"pin.dll"
        || base == L"pincrt.dll"
        || base == L"xed.dll"
        || base == L"tomware.dll"
        || base == L"tomware32.dll"
        || base == L"emptypintool.dll"
        || base == L"fidelityprobe.dll"
        || base == L"pin.exe";
}

bool DbiRegistry_IsHiddenPathA(const char* path)
{
    if (!path || !*path)
        return false;
    if (DbiRegistry_IsHiddenModuleNameA(path) || DbiRegistry_IsHiddenProcessNameA(path))
        return true;
    const std::string low = DbiRegistry_ToLowerA(path);
    return low.find("\\pin\\") != std::string::npos
        || low.find("\\pintool") != std::string::npos
        || low.find("pinvm.dll") != std::string::npos
        || low.find("tomware.dll") != std::string::npos;
}

bool DbiRegistry_IsHiddenPathW(const wchar_t* path)
{
    if (!path || !*path)
        return false;
    if (DbiRegistry_IsHiddenModuleNameW(path) || DbiRegistry_IsHiddenProcessNameW(path))
        return true;
    const std::wstring low = DbiRegistry_ToLowerW(path);
    return low.find(L"\\pin\\") != std::wstring::npos
        || low.find(L"\\pintool") != std::wstring::npos
        || low.find(L"pinvm.dll") != std::wstring::npos
        || low.find(L"tomware.dll") != std::wstring::npos;
}

bool DbiRegistry_IsHiddenIpcObjectNameA(const char* name)
{
    if (!name || !*name)
        return false;
    const std::string low = DbiRegistry_ToLowerA(name);
    return low.find("pin_") != std::string::npos
        || low.find("pinipc") != std::string::npos
        || low.find("pintool") != std::string::npos
        || low.find("pin_vm") != std::string::npos
        || low.find("tomware") != std::string::npos;
}

bool DbiRegistry_IsHiddenIpcObjectNameW(const wchar_t* name)
{
    if (!name || !*name)
        return false;
    const std::wstring low = DbiRegistry_ToLowerW(name);
    return low.find(L"pin_") != std::wstring::npos
        || low.find(L"pinipc") != std::wstring::npos
        || low.find(L"pintool") != std::wstring::npos
        || low.find(L"pin_vm") != std::wstring::npos
        || low.find(L"tomware") != std::wstring::npos;
}

static bool ContainsVmMarkerA(const std::string& low)
{
    return low.find("vmware") != std::string::npos
        || low.find("vbox") != std::string::npos
        || low.find("virtualbox") != std::string::npos
        || low.find("qemu") != std::string::npos
        || low.find("parallels") != std::string::npos
        || low.find("bochs") != std::string::npos
        || low.find("xen") != std::string::npos
        || low.find("innotek") != std::string::npos
        || low.find("virtual machine") != std::string::npos
        || low.find("acpi\\dsdt\\vbox") != std::string::npos;
}

static bool ContainsVmMarkerW(const std::wstring& low)
{
    return low.find(L"vmware") != std::wstring::npos
        || low.find(L"vbox") != std::wstring::npos
        || low.find(L"virtualbox") != std::wstring::npos
        || low.find(L"qemu") != std::wstring::npos
        || low.find(L"parallels") != std::wstring::npos
        || low.find(L"bochs") != std::wstring::npos
        || low.find(L"xen") != std::wstring::npos
        || low.find(L"innotek") != std::wstring::npos
        || low.find(L"virtual machine") != std::wstring::npos
        || low.find(L"acpi\\dsdt\\vbox") != std::wstring::npos;
}

bool DbiRegistry_IsVmRegistryPathA(const char* path)
{
    if (!path || !*path)
        return false;
    return ContainsVmMarkerA(DbiRegistry_ToLowerA(path));
}

bool DbiRegistry_IsVmRegistryPathW(const wchar_t* path)
{
    if (!path || !*path)
        return false;
    return ContainsVmMarkerW(DbiRegistry_ToLowerW(path));
}

bool DbiRegistry_IsVmArtifactFileA(const char* path)
{
    if (!path || !*path)
        return false;
    const std::string low = DbiRegistry_ToLowerA(path);
    return low.find("vboxmouse.sys") != std::string::npos
        || low.find("vboxguest.sys") != std::string::npos
        || low.find("vboxsf.sys") != std::string::npos
        || low.find("vboxvideo.sys") != std::string::npos
        || low.find("vboxhook.dll") != std::string::npos
        || low.find("vmmouse.sys") != std::string::npos
        || low.find("vmhgfs.sys") != std::string::npos
        || low.find("vmmemctl.sys") != std::string::npos
        || low.find("vmusbmouse.sys") != std::string::npos
        || low.find("vmci.sys") != std::string::npos
        || low.find("vmrawdsk.sys") != std::string::npos;
}

bool DbiRegistry_IsVmArtifactFileW(const wchar_t* path)
{
    if (!path || !*path)
        return false;
    const std::wstring low = DbiRegistry_ToLowerW(path);
    return low.find(L"vboxmouse.sys") != std::wstring::npos
        || low.find(L"vboxguest.sys") != std::wstring::npos
        || low.find(L"vboxsf.sys") != std::wstring::npos
        || low.find(L"vboxvideo.sys") != std::wstring::npos
        || low.find(L"vboxhook.dll") != std::wstring::npos
        || low.find(L"vmmouse.sys") != std::wstring::npos
        || low.find(L"vmhgfs.sys") != std::wstring::npos
        || low.find(L"vmmemctl.sys") != std::wstring::npos
        || low.find(L"vmusbmouse.sys") != std::wstring::npos
        || low.find(L"vmci.sys") != std::wstring::npos
        || low.find(L"vmrawdsk.sys") != std::wstring::npos;
}

bool DbiRegistry_IsVmArtifactPathW(const wchar_t* path)
{
    if (!path || !*path)
        return false;
    if (DbiRegistry_IsVmRegistryPathW(path) || DbiRegistry_IsVmArtifactFileW(path))
        return true;
    const std::wstring low = DbiRegistry_ToLowerW(path);
    // NT object paths used by direct syscalls (\\Registry\\..., \\??\\C:\\Windows\\System32\\drivers\\...)
    return ContainsVmMarkerW(low);
}

static void ScrubAsciiMarker(uint8_t* data, size_t len, const char* needle)
{
    const size_t n = std::strlen(needle);
    if (n == 0 || len < n)
        return;
    for (size_t i = 0; i + n <= len; ++i)
    {
        bool match = true;
        for (size_t j = 0; j < n; ++j)
        {
            const char c = static_cast<char>(data[i + j]);
            const char a = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
            const char b = (needle[j] >= 'A' && needle[j] <= 'Z')
                ? static_cast<char>(needle[j] - 'A' + 'a') : needle[j];
            if (a != b)
            {
                match = false;
                break;
            }
        }
        if (match)
        {
            for (size_t j = 0; j < n; ++j)
                data[i + j] = static_cast<uint8_t>('X');
            i += n - 1;
        }
    }
}

static void ScrubUtf16Marker(uint8_t* data, size_t len, const wchar_t* needle)
{
    const size_t n = std::wcslen(needle);
    if (n == 0 || len < n * 2)
        return;
    for (size_t i = 0; i + n * 2 <= len; i += 2)
    {
        bool match = true;
        for (size_t j = 0; j < n; ++j)
        {
            wchar_t c = 0;
            std::memcpy(&c, &data[i + j * 2], sizeof(wchar_t));
            wchar_t a = (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c - L'A' + L'a') : c;
            wchar_t b = needle[j];
            if (b >= L'A' && b <= L'Z')
                b = static_cast<wchar_t>(b - L'A' + L'a');
            if (a != b)
            {
                match = false;
                break;
            }
        }
        if (match)
        {
            for (size_t j = 0; j < n; ++j)
            {
                const wchar_t x = L'X';
                std::memcpy(&data[i + j * 2], &x, sizeof(wchar_t));
            }
            i += (n * 2) - 2;
        }
    }
}

bool DbiRegistry_IsVmMacOui(const unsigned char* mac, unsigned long length)
{
    if (!mac || length < 3)
        return false;
    static const unsigned char kOui[][3] = {
        { 0x00, 0x0C, 0x29 }, // VMware
        { 0x00, 0x50, 0x56 }, // VMware
        { 0x00, 0x05, 0x69 }, // VMware
        { 0x08, 0x00, 0x27 }, // VirtualBox
        { 0x00, 0x15, 0x5D }, // Hyper-V
        { 0x00, 0x16, 0x3E }, // Xen
        { 0x52, 0x54, 0x00 }, // QEMU/KVM
        { 0x00, 0x1C, 0x42 }, // Parallels
    };
    for (size_t i = 0; i < sizeof(kOui) / sizeof(kOui[0]); ++i)
    {
        if (mac[0] == kOui[i][0] && mac[1] == kOui[i][1] && mac[2] == kOui[i][2])
            return true;
    }
    return false;
}

bool DbiRegistry_ScrubVmMacOui(unsigned char* mac, unsigned long length)
{
    if (!DbiRegistry_IsVmMacOui(mac, length))
        return false;
    // Locally administered unicast OUI (bit1 of first octet set) — not a published guest OUI.
    mac[0] = 0x02;
    mac[1] = 0x11;
    mac[2] = 0x22;
    return true;
}

bool DbiRegistry_ScrubVmFirmwareBuffer(void* buffer, size_t length)
{
    if (!buffer || length == 0 || length > (16 * 1024 * 1024))
        return false;

    // Pin's MSVC kit may not expose vector::data(); use &v[0] for buffer access.
    std::vector<uint8_t> local(length);
    uint8_t* localPtr = length ? &local[0] : nullptr;
    if (!localPtr || PIN_SafeCopy(localPtr, buffer, length) != length)
        return false;

    static const char* kAscii[] = {
        "VMware", "VMWARE", "VirtualBox", "VBOX", "innotek", "Innotek",
        "QEMU", "Bochs", "Parallels", "Xen", "KVMKVMKVM", "Virtual Machine",
        "VMware, Inc.", "Oracle Corporation"
    };
    static const wchar_t* kUtf16[] = {
        L"VMware", L"VirtualBox", L"VBOX", L"innotek", L"QEMU", L"Bochs",
        L"Parallels", L"Xen", L"Virtual Machine", L"VMware, Inc."
    };

    std::vector<uint8_t> before = local;
    for (const char* m : kAscii)
        ScrubAsciiMarker(localPtr, local.size(), m);
    for (const wchar_t* m : kUtf16)
        ScrubUtf16Marker(localPtr, local.size(), m);

    if (local != before)
    {
        PIN_SafeCopy(buffer, localPtr, length);
        return true;
    }
    return false;
}

void DbiRegistry_RegisterHiddenRegion(ADDRINT base, SIZE_T size, bool isCodeCache)
{
    if (base == 0 || size == 0)
        return;

    const ADDRINT end = base + size;
    PIN_GetLock(&g_regLock, 1);
    for (auto& r : g_hiddenRegions)
    {
        if (base <= r.end && end >= r.start)
        {
            if (base < r.start) r.start = base;
            if (end > r.end) r.end = end;
            r.isCodeCache = r.isCodeCache || isCodeCache;
            PIN_ReleaseLock(&g_regLock);
            return;
        }
    }
    HiddenRegion nr;
    nr.start = base;
    nr.end = end;
    nr.isCodeCache = isCodeCache;
    g_hiddenRegions.push_back(nr);
    PIN_ReleaseLock(&g_regLock);
}

bool DbiRegistry_IsHiddenAddress(ADDRINT addr, ADDRINT* outBase, SIZE_T* outSize)
{
    if (addr == 0)
        return false;

    PIN_GetLock(&g_regLock, 1);
    for (const auto& r : g_hiddenRegions)
    {
        if (addr >= r.start && addr < r.end)
        {
            if (outBase) *outBase = r.start;
            if (outSize) *outSize = static_cast<SIZE_T>(r.end - r.start);
            PIN_ReleaseLock(&g_regLock);
            return true;
        }
    }
    PIN_ReleaseLock(&g_regLock);
    return false;
}

static void DiscoverPinAndSpoofPids()
{
    g_currentPid = static_cast<uint32_t>(WindowsAPI::GetCurrentProcessId());
    g_pinPid = 0;
    g_spoofParentPid = 0;

    WindowsAPI::HANDLE snap = WindowsAPI::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == reinterpret_cast<WindowsAPI::HANDLE>(static_cast<intptr_t>(-1)))
        return;

    uint32_t myParentPid = 0;
    uint32_t explorerPid = 0;
    uint32_t pinGrandParentPid = 0;

    WindowsAPI::PROCESSENTRY32W pe;
    std::memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);

    // First pass: find our parent PID, explorer.exe, and any pin.exe process.
    if (WindowsAPI::Process32FirstW(snap, &pe))
    {
        do
        {
            if (pe.th32ProcessID == g_currentPid)
                myParentPid = pe.th32ParentProcessID;

            if (DbiRegistry_ToLowerW(pe.szExeFile) == L"explorer.exe" && explorerPid == 0)
                explorerPid = pe.th32ProcessID;
        } while (WindowsAPI::Process32NextW(snap, &pe));
    }

    // Second pass: confirm whether our parent is pin.exe and resolve its parent.
    std::memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    if (WindowsAPI::Process32FirstW(snap, &pe))
    {
        do
        {
            if (pe.th32ProcessID == myParentPid && DbiRegistry_IsHiddenProcessNameW(pe.szExeFile))
            {
                g_pinPid = pe.th32ProcessID;
                pinGrandParentPid = pe.th32ParentProcessID;
            }
            else if (g_pinPid == 0 && DbiRegistry_IsHiddenProcessNameW(pe.szExeFile))
            {
                g_pinPid = pe.th32ProcessID;
            }
        } while (WindowsAPI::Process32NextW(snap, &pe));
    }

    WindowsAPI::CloseHandle(snap);

    if (explorerPid != 0)
        g_spoofParentPid = explorerPid;
    else if (pinGrandParentPid != 0 && pinGrandParentPid != g_pinPid)
        g_spoofParentPid = pinGrandParentPid;
    else
        g_spoofParentPid = 4; // System fallback when explorer is absent
}

static void RegisterSelfAndPinMemoryRegions()
{
    // Register the pintool's own allocation base.
    WindowsAPI::MEMORY_BASIC_INFORMATION mbi;
    std::memset(&mbi, 0, sizeof(mbi));
    if (WindowsAPI::VirtualQuery(reinterpret_cast<WindowsAPI::LPCVOID>(&DbiRegistry_Init), &mbi, sizeof(mbi)) != 0)
    {
        ADDRINT allocBase = reinterpret_cast<ADDRINT>(mbi.AllocationBase);
        ADDRINT cursor = allocBase;
        SIZE_T totalSize = 0;
        while (WindowsAPI::VirtualQuery(reinterpret_cast<WindowsAPI::LPCVOID>(cursor), &mbi, sizeof(mbi)) != 0)
        {
            if (reinterpret_cast<ADDRINT>(mbi.AllocationBase) != allocBase)
                break;
            totalSize += static_cast<SIZE_T>(mbi.RegionSize);
            cursor += static_cast<ADDRINT>(mbi.RegionSize);
        }
        DbiRegistry_RegisterHiddenRegion(allocBase, totalSize, false);
    }

    // Scan user-space private RWX/executable allocations created before
    // ApplicationStart: before target code executes, private RWX regions belong
    // to Intel Pin's JIT code cache and internal runtime pools.
    ADDRINT addr = 0x10000;
#if defined(TARGET_IA32E) || defined(_WIN64)
    const ADDRINT maxAddr = 0x00007FFFFFFF0000ULL;
#else
    const ADDRINT maxAddr = 0x7FFF0000UL;
#endif

    SIZE_T dbiPrivateBytes = 0;
    while (addr < maxAddr)
    {
        std::memset(&mbi, 0, sizeof(mbi));
        if (WindowsAPI::VirtualQuery(reinterpret_cast<WindowsAPI::LPCVOID>(addr), &mbi, sizeof(mbi)) == 0)
            break;

        const SIZE_T rsize = static_cast<SIZE_T>(mbi.RegionSize);
        if (rsize == 0)
            break;

        const bool isCommitted = (mbi.State == MEM_COMMIT);
        const bool isPrivate = (mbi.Type == MEM_PRIVATE);
        const bool isExecRw = (mbi.Protect == PAGE_EXECUTE_READWRITE || mbi.Protect == PAGE_EXECUTE_WRITECOPY);

        // Identify Pin's code cache (private RWX allocations >= 64 KB) and
        // Pin's high-base DLLs (e.g. 0xC5000000 pintool / Pin VM runtime).
        if (isCommitted && isPrivate && isExecRw && rsize >= 65536)
        {
            DbiRegistry_RegisterHiddenRegion(
                reinterpret_cast<ADDRINT>(mbi.BaseAddress), rsize, true);
            dbiPrivateBytes += rsize;
        }
        else if (isCommitted && DbiRegistry_IsHiddenAddress(reinterpret_cast<ADDRINT>(mbi.BaseAddress)))
        {
            dbiPrivateBytes += rsize;
        }

        const ADDRINT next = reinterpret_cast<ADDRINT>(mbi.BaseAddress) + static_cast<ADDRINT>(rsize);
        if (next <= addr)
            break;
        addr = next;
    }

    // Estimate Pin RAM delta: at least the sum of registered DBI regions,
    // bounded conservatively against current process WorkingSetSize.
    using K32GetProcessMemoryInfoFn = WindowsAPI::BOOL(WINAPI*)(
        WindowsAPI::HANDLE, WindowsAPI::PPROCESS_MEMORY_COUNTERS, WindowsAPI::DWORD);
    WindowsAPI::HMODULE hK32 = WindowsAPI::GetModuleHandleA("kernel32.dll");
    K32GetProcessMemoryInfoFn fnGetMemInfo = hK32
        ? reinterpret_cast<K32GetProcessMemoryInfoFn>(
            WindowsAPI::GetProcAddress(hK32, "K32GetProcessMemoryInfo"))
        : nullptr;

    WindowsAPI::PROCESS_MEMORY_COUNTERS_EX pmc;
    std::memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    if (fnGetMemInfo && fnGetMemInfo(
            WindowsAPI::GetCurrentProcess(),
            reinterpret_cast<WindowsAPI::PPROCESS_MEMORY_COUNTERS>(&pmc),
            sizeof(pmc)))
    {
        SIZE_T currentWs = static_cast<SIZE_T>(pmc.WorkingSetSize);
        // Reserve at least 4 MB as plausible native target baseline.
        const SIZE_T minNativeFloor = 4 * 1024 * 1024;
        if (dbiPrivateBytes > 0 && currentWs > minNativeFloor)
        {
            SIZE_T maxSubtract = currentWs - minNativeFloor;
            g_baselineRamDeltaBytes = (dbiPrivateBytes < maxSubtract) ? dbiPrivateBytes : maxSubtract;
        }
        else if (currentWs > 24 * 1024 * 1024)
        {
            // Conservative fallback: typical Pin runtime overhead (~20 MB).
            g_baselineRamDeltaBytes = currentWs - 6 * 1024 * 1024;
        }
    }
}

static void CaptureHandleBaseline()
{
    WindowsAPI::DWORD count = 0;
    if (WindowsAPI::GetProcessHandleCount(WindowsAPI::GetCurrentProcess(), &count))
    {
        // A clean native Windows x64 console process typically starts with ~18-24 handles.
        // Subtracting excess handles opened by Pin/pintool restores native-like counts.
        const uint32_t typicalNativeStartupHandles = 20;
        if (count > typicalNativeStartupHandles)
            g_baselineHandleDelta = static_cast<uint32_t>(count) - typicalNativeStartupHandles;
        else
            g_baselineHandleDelta = 0;
    }
}

void DbiRegistry_Init()
{
    if (g_initialized)
        return;
    PIN_InitLock(&g_regLock);
    g_initialized = true;
    g_currentPid = static_cast<uint32_t>(WindowsAPI::GetCurrentProcessId());
}

void DbiRegistry_OnImageLoad(IMG img)
{
    if (!g_initialized)
        DbiRegistry_Init();
    if (!IMG_Valid(img))
        return;

    const std::string& imgName = IMG_Name(img);
    if (DbiRegistry_IsHiddenPathA(imgName.c_str()))
    {
        const ADDRINT low = IMG_LowAddress(img);
        const ADDRINT high = IMG_HighAddress(img);
        if (high > low)
            DbiRegistry_RegisterHiddenRegion(low, static_cast<SIZE_T>(high - low), false);
    }
}

void DbiRegistry_CaptureBaselines()
{
    if (!g_initialized)
        DbiRegistry_Init();
    if (g_baselinesCaptured)
        return;

    DiscoverPinAndSpoofPids();
    RegisterSelfAndPinMemoryRegions();
    CaptureHandleBaseline();
    g_baselinesCaptured = true;
}

uint32_t DbiRegistry_GetCurrentPid()
{
    return g_currentPid;
}

uint32_t DbiRegistry_GetPinPid()
{
    return g_pinPid;
}

uint32_t DbiRegistry_GetSpoofParentPid()
{
    return g_spoofParentPid;
}

bool DbiRegistry_IsCurrentProcessHandle(WindowsAPI::HANDLE hProcess)
{
    if (hProcess == nullptr)
        return false;
    if (hProcess == reinterpret_cast<WindowsAPI::HANDLE>(static_cast<intptr_t>(-1)))
        return true;
    const WindowsAPI::DWORD pid = WindowsAPI::GetProcessId(hProcess);
    return (pid != 0 && static_cast<uint32_t>(pid) == g_currentPid);
}

uint32_t DbiRegistry_GetBaselineHandleDelta()
{
    return g_baselineHandleDelta;
}

SIZE_T DbiRegistry_GetBaselineRamDeltaBytes()
{
    return g_baselineRamDeltaBytes;
}
