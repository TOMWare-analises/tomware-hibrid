#pragma once

#ifndef INSTRUMENTATION_H
#define INSTRUMENTATION_H

#include "pin.H"

#include <cctype>
#include <cstdint>
#include <cwctype>
#include <deque>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>

#include "NtStructures.h"
#include "Utils.h"
#include "InstrumentationUtils.h"
#include "regvalue_utils.h"
#include "InstMemcmpMask.h"

typedef void (*RTNFunction)(RTN, VOID*);

struct CallContext
{
    ADDRINT rtnAddress;
    std::stringstream stringStream;
    VOID* functionArgs;
    THREADID threadId;

    CallContext(THREADID tid, ADDRINT rtnAddr, VOID* args)
        : rtnAddress(rtnAddr), functionArgs(args), threadId(tid) {}
};

BOOL IsMainExecutable(ADDRINT address);
ADDRINT GetRtnAddr(ADDRINT instAddress);
std::string getFileName(const std::string& filePath);
VOID PauseAtAddress(ADDRINT address);
void InitStrategies();
VOID InstrumentFunctions(IMG img, VOID* v);

int InitInstrumentation();

#endif // INSTRUMENTATION_H
