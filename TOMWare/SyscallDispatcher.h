#pragma once
#ifndef SYSCALL_DISPATCHER_H
#define SYSCALL_DISPATCHER_H

#include "pin.H"
#include "CallerAttribution.h"
#include <cstdint>

// Known NT syscalls tracked by TOMWare v2 via dynamic SSN resolution from ntdll.dll.
// Intercepting at the Pin syscall boundary defeats direct-syscall evasion
// (SysWhispers / Hell's Gate / ntdll unhooking) without patching ntdll bytes in memory.
enum TomwareSyscallId
{
    SYSCALL_UNKNOWN = 0,
    SYSCALL_NT_QUERY_INFORMATION_PROCESS,
    SYSCALL_NT_SET_INFORMATION_THREAD,
    SYSCALL_NT_QUERY_SYSTEM_INFORMATION,
    SYSCALL_NT_QUERY_VIRTUAL_MEMORY,
    SYSCALL_NT_PROTECT_VIRTUAL_MEMORY,
    SYSCALL_NT_ALLOCATE_VIRTUAL_MEMORY,
    SYSCALL_NT_FREE_VIRTUAL_MEMORY,
    SYSCALL_NT_OPEN_PROCESS,
    SYSCALL_NT_OPEN_EVENT,
    SYSCALL_NT_OPEN_MUTANT,
    SYSCALL_NT_OPEN_SECTION,
    SYSCALL_NT_QUERY_OBJECT,
    SYSCALL_NT_GET_CONTEXT_THREAD,
    SYSCALL_NT_SET_CONTEXT_THREAD,
    SYSCALL_NT_CREATE_THREAD_EX,
    SYSCALL_NT_DELAY_EXECUTION,
    SYSCALL_NT_QUERY_SYSTEM_TIME,
    SYSCALL_NT_QUERY_PERFORMANCE_COUNTER,
    SYSCALL_NT_CLOSE,
    // Anti-VM / anti-sandbox direct-syscall surface (pinVMShield + Park/Check Point parity)
    SYSCALL_NT_OPEN_KEY,
    SYSCALL_NT_OPEN_KEY_EX,
    SYSCALL_NT_QUERY_VALUE_KEY,
    SYSCALL_NT_CREATE_FILE,
    SYSCALL_NT_QUERY_ATTRIBUTES_FILE,
    SYSCALL_NT_QUERY_FULL_ATTRIBUTES_FILE,
    SYSCALL_COUNT
};

struct SyscallCallState
{
    bool active;
    TomwareSyscallId id;
    ADDRINT sysnum;
    ADDRINT args[6];
    uint64_t userData[4];
    CallerOrigin callerOrigin;
    bool isDirectSyscall;
    bool isIndirectSyscall;
    bool overrideReturn;
    ADDRINT forcedReturnValue;
};

typedef void (*TomwareSyscallEntryCb)(
    THREADID tid, CONTEXT* ctxt, SYSCALL_STANDARD std, SyscallCallState* state);
typedef void (*TomwareSyscallExitCb)(
    THREADID tid, CONTEXT* ctxt, SYSCALL_STANDARD std, SyscallCallState* state, ADDRINT retVal);

void SyscallDispatcher_Init();
void SyscallDispatcher_OnImageLoad(IMG img);
void SyscallDispatcher_Register(
    TomwareSyscallId id,
    TomwareSyscallEntryCb entryCb,
    TomwareSyscallExitCb exitCb);

bool SyscallDispatcher_HasSsn(TomwareSyscallId id);

#endif // SYSCALL_DISPATCHER_H
