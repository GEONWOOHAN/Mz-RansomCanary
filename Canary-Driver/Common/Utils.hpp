#pragma once

//
// Utils.hpp
// Type aliases, a compile-time string buffer, and an RAII queued spinlock wrapper.
//

#include <ntddk.h>

#include "Log.hpp"

using u8  = UINT8;
using u16 = UINT16;
using u32 = UINT32;
using u64 = UINT64;

using i8  = INT8;
using i16 = INT16;
using i32 = INT32;
using i64 = INT64;

using usize = size_t;
using uptr  = ULONG_PTR;

#ifndef countof
#define countof(arr) ((sizeof(arr)) / (sizeof(arr[0])))
#endif


// Compile-time string buffer parameterised by character type C and array length N.
// N is deduced automatically from string literal arguments, so the buffer always
// matches the literal exactly (including the null terminator).
template<typename C, size_t N>
class GenericBuffer
{
public:
    constexpr GenericBuffer(const C (&str)[N]) noexcept
    {
        for ( size_t i = 0; i < N; i++ )
            m_buffer[i] = str[i];
    }

    constexpr size_t         size()  const noexcept { return N - 1; }
    constexpr operator       C*()          noexcept { return m_buffer; }
    constexpr operator const C*()    const noexcept { return m_buffer; }
    const C* get()                   const noexcept { return m_buffer; }

private:
    C m_buffer[N] {};
};

// Deduction guide: GenericBuffer("literal") deduces C=char, N=sizeof literal.
template<typename C, size_t N>
GenericBuffer(const C (&)[N]) -> GenericBuffer<C, N>;

using basic_string  = GenericBuffer<char,    1>;  // placeholder; actual type deduced per literal
using basic_wstring = GenericBuffer<wchar_t, 1>;


namespace Utils
{

// RAII scope guard compatible with any type exposing Lock() / Unlock().
template<typename T>
class KLock
{
public:
    KLock(T& lock) : m_Lock(lock) { m_Lock.Lock(); }
    ~KLock() { m_Lock.Unlock(); }

private:
    T& m_Lock;
};


// Queued spinlock wrapper providing RAII-compatible Lock() / Unlock() semantics.
class KQueuedSpinLock
{
public:
    KQueuedSpinLock()  { KeInitializeSpinLock(&m_SpinLock); }
    ~KQueuedSpinLock() {}

    void Lock()   { ::KeAcquireInStackQueuedSpinLock(&m_SpinLock, &m_LockQueueHandle); }
    void Unlock() { ::KeReleaseInStackQueuedSpinLock(&m_LockQueueHandle); }

private:
    KSPIN_LOCK         m_SpinLock          = 0;
    KLOCK_QUEUE_HANDLE m_LockQueueHandle   = {0};
};

} // namespace Utils
