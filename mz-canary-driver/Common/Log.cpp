#include "Log.hpp"


namespace Log
{

void
Log(_In_ const wchar_t* FormatString, ...)
{
    va_list args;
    va_start(args, FormatString);

    char narrowFormat[1024] = {0};

    for (size_t i = 0; i < 1023 && FormatString[i] != L'\0'; i++)
    {
        if ( FormatString[i] < 128 )
        {
            narrowFormat[i] = (char)FormatString[i];
        }
        else
        {
            narrowFormat[i] = '?';
        }
    }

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
        for ( size_t i = 0; i < 255 && prefix[i] != L'\0'; i++ )
        {
            if ( prefix[i] < 128 )
            {
                narrowPrefix[i] = (char)prefix[i];
            }
            else
            {
                narrowPrefix[i] = '?';
            }
        }
    }

    if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )
    {
        ::DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, "[-] %s failed with Status=0x%08X\n", narrowPrefix, Status);
    }
}

} // namespace Log
