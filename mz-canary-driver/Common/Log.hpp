#pragma once

//
// Log.hpp
// Kernel debug logging macros and functions.
// An IRQL guard is included at both the macro and function level;
// logging occurs only at <= DISPATCH_LEVEL.
//

#include <ntddk.h>
#include <stdarg.h>


namespace Log
{
void
Log(_In_ const wchar_t* FormatString, ...);

void
Log(_In_ const char* FormatString, ...);

void
ntperror(_In_ const wchar_t* prefix, _In_ NTSTATUS Status);
}; // namespace Log


// Macro-level IRQL gate avoids the function-call overhead above DISPATCH_LEVEL.
// ##__VA_ARGS__ suppresses the trailing comma when the variadic list is empty.

#ifdef _DEBUG
#define dbg(fmt, ...)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )                                                                    \
        {                                                                                                              \
            Log::Log(L"[=] " fmt L"\n", ##__VA_ARGS__);                                                               \
        }                                                                                                              \
    } while ( 0 )
#else
#define dbg(fmt, ...)
#endif

#define ok(fmt, ...)                                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )                                                                    \
        {                                                                                                              \
            Log::Log(L"[+] " fmt L"\n", ##__VA_ARGS__);                                                               \
        }                                                                                                              \
    } while ( 0 )

#define info(fmt, ...)                                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )                                                                    \
        {                                                                                                              \
            Log::Log(L"[*] " fmt L"\n", ##__VA_ARGS__);                                                               \
        }                                                                                                              \
    } while ( 0 )

#define warn(fmt, ...)                                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )                                                                    \
        {                                                                                                              \
            Log::Log(L"[!] " fmt L"\n", ##__VA_ARGS__);                                                               \
        }                                                                                                              \
    } while ( 0 )

#define err(fmt, ...)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )                                                                    \
        {                                                                                                              \
            Log::Log(L"[-] " fmt L"\n", ##__VA_ARGS__);                                                               \
        }                                                                                                              \
    } while ( 0 )

#define perror(fmt, ...) Log::ntperror(fmt, ##__VA_ARGS__)
