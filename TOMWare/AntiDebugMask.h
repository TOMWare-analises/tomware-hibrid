#pragma once
#ifndef ANTIDEBUG_MASK_H
#define ANTIDEBUG_MASK_H

#include "pin.H"

VOID AntiDebugMask_Init(bool enableStructural = true, bool enableTemporal = true);
VOID AntiDebugMask_SimulateDebug_Init();
VOID AntiDebugMask_OnMainExecutable();

#endif // ANTIDEBUG_MASK_H
