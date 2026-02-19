#pragma once

//
// SharedMemory.hpp
// Lock-free circular queue shared between the minifilter driver and the
// usermode monitor. The kernel is the sole owner of queue initialization;
// usermode connects after the driver is loaded and synchronizes ReadPos
// to the current WritePos to avoid processing stale events.
//

#ifdef KERNEL_MODE
#include <fltKernel.h>
#else
#include <Windows.h>
#endif

#define SHARED_MEMORY_SIZE 32768
#define SHARED_SECTION_NAME L"\\BaseNamedObjects\\CanaryMonitorSharedMem"

// Queue capacity. Each CANARY_EVENT is ~424 bytes; 32 slots fit in 32 KB.
#define CANARY_QUEUE_SIZE 32

// Per-event record written by the kernel and consumed by usermode.
typedef struct _CANARY_EVENT
{
    ULONG SuspendedPid;          // PID of the suspect process
    WCHAR ProcessName[64];       // image name (from PsGetProcessImageFileName)
    WCHAR CanaryFilePath[128];   // volume-relative path to the canary file
    WCHAR VolumeDosName[8];      // DOS volume prefix, e.g. "C:"
    LARGE_INTEGER DetectionTime; // system time at detection
    ULONG IrpType;               // IRP_MJ_* major function code
    ULONG FileInformationClass;  // FILE_INFORMATION_CLASS (SET_INFORMATION only)
    ULONG NeedsResume;           // 1 = resume process after dump, 0 = keep suspended
    ULONG SequenceNumber;        // monotonically increasing event counter

} CANARY_EVENT, *PCANARY_EVENT;

// Shared memory layout: header followed by a fixed-size event ring.
typedef struct _CANARY_SHARED_QUEUE
{
    volatile LONG WritePos;  // producer index (kernel, atomic increment)
    volatile LONG ReadPos;   // consumer index (usermode)
    volatile LONG EventFlag; // set by kernel to signal pending events

    ULONG TotalDetections; // cumulative events enqueued
    ULONG OverflowCount;   // events dropped due to queue saturation
    ULONG LastError;       // last internal error code

    CANARY_EVENT Events[CANARY_QUEUE_SIZE];

} CANARY_SHARED_QUEUE, *PCANARY_SHARED_QUEUE;

// Backward-compatibility aliases used across both components.
typedef CANARY_SHARED_QUEUE CANARY_SHARED_DATA;
typedef PCANARY_SHARED_QUEUE PCANARY_SHARED_DATA;
