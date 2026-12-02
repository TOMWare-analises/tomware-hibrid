#pragma once
#ifndef SANITIZE_PIN_ENV_VARS
#define SANITIZE_PIN_ENV_VARS

#include "pin.H"

enum class EnvScrubResult
{
    VAR_NOT_FOUND,
    CLEARED_IN_PLACE,
    CLEARED_REALLOC
};

VOID SanitizePinEnvVars_Init();

#endif // SANITIZE_PIN_ENV_VARS
