#pragma once
#ifndef INST_MEMCMP_MASK_H
#define INST_MEMCMP_MASK_H

#include "pin.H"
#include "InstrumentationStrategy.h"

class InstMemcmpMask : public InstrumentationStrategy
{
public:
    static VOID InstrumentFunction(RTN rtn, VOID* v);
};

void InstMemcmpMask_LoadSignatures(const char* path);
void InstMemcmpMask_Init();

#endif // INST_MEMCMP_MASK_H
