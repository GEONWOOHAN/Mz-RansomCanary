#include "Log.hpp"

namespace Log
{

// ASCII-range-only wide-to-narrow conversion; non-ASCII characters are replaced with '?'.
static void
WideToNarrow(const wchar_t* src, char* dst, size_t dstSize)
{
    size_t i;
    for ( i = 0; i < dstSize - 1 && src[i] != L'\0'; i++ )
    {
        dst[i] = (src[i] < 128) ? (char)src[i] : '?';
    }
    dst[i] = '\0';
}

void
Log(_In_ const wchar_t* FormatString, ...)
{
    va_list args;
    va_start(args, FormatString);

    char narrowFormat[1024] = {0};
    WideToNarrow(FormatString, narrowFormat, sizeof(narrowFormat));

    if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )
    {
        ::vDbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, narrowFormat, args);
    }
    va_end(args);
}

void
Log(_In_ const char* FormatString, ...)
{
    va_list args;
    va_start(args, FormatString);
    if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )
    {
        ::vDbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, FormatString, args);
    }
    va_end(args);
}

void
ntperror(_In_ const wchar_t* prefix, _In_ NTSTATUS Status)
{
    char narrowPrefix[256] = {0};
    if ( prefix )
    {
        WideToNarrow(prefix, narrowPrefix, sizeof(narrowPrefix));
    }

    if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )
    {
        ::DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, "[-] %s failed with Status=0x%08X\n", narrowPrefix, Status);
    }
}

} // namespace Log
