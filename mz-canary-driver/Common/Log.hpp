#pragma once

#include <ntddk.h>

#define _NO_CRT_STDIO_INLINE 1
#include <stdarg.h>
#include <stdio.h>

#define WIDEN2(x) L##x
#define WIDEN(x) WIDEN2(x)
#define __WFILE__ WIDEN(__FILE__)
#define __WFUNCTION__ WIDEN(__FUNCTION__)


namespace Log
{
void
Log(_In_ const wchar_t* FormatString, ...);

void
Log(_In_ const char* FormatString, ...);

void
ntperror(_In_ const wchar_t* prefix, _In_ NTSTATUS Status);
}; // namespace Log


  #ifdef _DEBUG
#define dbg(fmt, ...)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )                                                                    \
        {                                                                                                              \
            Log::Log(L"[=] " fmt L"\n", __VA_ARGS__);                                                                  \
        }                                                                                                              \
    } while ( 0 )
#else
#define dbg(fmt, ...)
#endif // _DEBUG

#define ok(fmt, ...)                                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )                                                                    \
        {                                                                                                              \
            Log::Log(L"[+] " fmt L"\n", __VA_ARGS__);                                                                  \
        }                                                                                                              \
    } while ( 0 )

#define info(fmt, ...)                                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )                                                                    \
        {                                                                                                              \
            Log::Log(L"[*] " fmt L"\n", __VA_ARGS__);                                                                  \
        }                                                                                                              \
    } while ( 0 )

#define warn(fmt, ...)                                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )                                                                    \
        {                                                                                                              \
            Log::Log(L"[!] " fmt L"\n", __VA_ARGS__);                                                                  \
        }                                                                                                              \
    } while ( 0 )

#define err(fmt, ...)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )                                                                    \
        {                                                                                                              \
            Log::Log(L"[-] " fmt L"\n", __VA_ARGS__);                                                                  \
        }                                                                                                              \
    } while ( 0 )

#define perror(fmt, ...) Log::ntperror(fmt, __VA_ARGS__)
