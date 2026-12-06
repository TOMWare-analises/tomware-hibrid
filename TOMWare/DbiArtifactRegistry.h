#pragma once
#ifndef DBI_ARTIFACT_REGISTRY_H
#define DBI_ARTIFACT_REGISTRY_H

#include "pin.H"
#include "utils.h"
#include <cstdint>
#include <string>

// Centralized runtime registry of Intel Pin / TOMWare artifacts shared across
// all countermeasure modules (ProcessEnumMask, InstMemcmpMask, SkewMask,
// AntiDebugMask, SanitizePinEnvVars).

void DbiRegistry_Init();
void DbiRegistry_CaptureBaselines();
void DbiRegistry_OnImageLoad(IMG img);

// Process / Parent PID tracking
uint32_t DbiRegistry_GetCurrentPid();
uint32_t DbiRegistry_GetPinPid();
uint32_t DbiRegistry_GetSpoofParentPid();
bool DbiRegistry_IsCurrentProcessHandle(WindowsAPI::HANDLE hProcess);

// Memory / Code-Cache region tracking
void DbiRegistry_RegisterHiddenRegion(ADDRINT base, SIZE_T size, bool isCodeCache);
bool DbiRegistry_IsHiddenAddress(ADDRINT addr, ADDRINT* outBase = nullptr, SIZE_T* outSize = nullptr);

// Baseline resource deltas introduced by Intel Pin + pintool
uint32_t DbiRegistry_GetBaselineHandleDelta();
SIZE_T DbiRegistry_GetBaselineRamDeltaBytes();

// Case-insensitive artifact name matchers
std::string DbiRegistry_ToLowerA(const char* value);
std::wstring DbiRegistry_ToLowerW(const wchar_t* value);
std::string DbiRegistry_BaseNameA(const char* path);
std::wstring DbiRegistry_BaseNameW(const wchar_t* path);

bool DbiRegistry_IsHiddenProcessNameA(const char* exeFile);
bool DbiRegistry_IsHiddenProcessNameW(const wchar_t* exeFile);
bool DbiRegistry_IsHiddenModuleNameA(const char* moduleName);
bool DbiRegistry_IsHiddenModuleNameW(const wchar_t* moduleName);
bool DbiRegistry_IsHiddenPathA(const char* path);
bool DbiRegistry_IsHiddenPathW(const wchar_t* path);
bool DbiRegistry_IsHiddenIpcObjectNameA(const char* name);
bool DbiRegistry_IsHiddenIpcObjectNameW(const wchar_t* name);

// Anti-VM / anti-sandbox path & firmware helpers (shared by WinAPI + syscall policy)
bool DbiRegistry_IsVmRegistryPathA(const char* path);
bool DbiRegistry_IsVmRegistryPathW(const wchar_t* path);
bool DbiRegistry_IsVmArtifactFileA(const char* path);
bool DbiRegistry_IsVmArtifactFileW(const wchar_t* path);
bool DbiRegistry_IsVmArtifactPathW(const wchar_t* path);
// Overwrite known hypervisor vendor strings in-place (ASCII + UTF-16LE). Returns true if scrubbed.
bool DbiRegistry_ScrubVmFirmwareBuffer(void* buffer, size_t length);

// Anti-VM MAC OUI (VMware/VBox/Hyper-V/Xen/QEMU). Returns true if the OUI is a known guest NIC.
bool DbiRegistry_IsVmMacOui(const unsigned char* mac, unsigned long length);
// Rewrite VM OUIs in-place to a locally-administered non-guest pattern. Returns true if scrubbed.
bool DbiRegistry_ScrubVmMacOui(unsigned char* mac, unsigned long length);

#endif // DBI_ARTIFACT_REGISTRY_H
