// SPDX-License-Identifier: MIT
#pragma once

#define CK_PTR *
#define CK_DECLARE_FUNCTION(result, name) result name
#define CK_DECLARE_FUNCTION_POINTER(result, name) result (*name)
#define CK_CALLBACK_FUNCTION(result, name) result (*name)
#define NULL_PTR nullptr

// VeraCrypt and the Windows Cryptoki ABI use byte packing. On Unix the
// official headers use the platform's native alignment and unsigned long.
#ifdef _WIN32
#pragma pack(push, 1)
#endif
#include "third_party/pkcs11/pkcs11.h"
#ifdef _WIN32
#pragma pack(pop)
#endif

#ifdef _WIN32
// The .def file exports the entry point without changing OASIS declarations.
#define BRIDGE_EXPORT extern "C"
#else
#define BRIDGE_EXPORT extern "C" __attribute__((visibility("default")))
#endif
