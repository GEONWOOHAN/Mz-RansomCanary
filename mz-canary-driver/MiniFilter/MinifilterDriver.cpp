/*
 * MinifilterDriver.cpp
 *
 * Filesystem minifilter for canary-based ransomware detection.
 * Monitors five IRP types (CREATE, READ, WRITE, CLEANUP, SET_INFORMATION)
 * on canary files and publishes events to a lock-free shared memory queue
 * consumed by the CanaryMonitor usermode component.
 *
 * Based on canary-driver by Christophe Alladoum (Elastic).
 */

#include "MinifilterDriver.hpp"

#include "Log.hpp"
#include "SharedMemory.hpp"
#include "Utils.hpp"


#pragma prefast(disable : __WARNING_ENCODE_MEMBER_FUNCTION_POINTER, "Not valid for kernel mode drivers")

#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, DriverEntry)
#pragma alloc_text(PAGE, MinifilterDriverUnload)
#pragma alloc_text(PAGE, MinifilterDriverInstanceSetup)
#endif

// Canary filename pattern; matches all extensions.
#define MAGIC_FILENAME_PATTERN L"*\\MZCOMPANY.*"

GlobalContext* Context {nullptr};


// Forward declarations.
static NTSTATUS InitializeSharedMemory();
static NTSTATUS NotifyUsermode(ULONG ProcessId, PCUNICODE_STRING FilePath, PFLT_VOLUME Volume, ULONG IrpMajorFunction, ULONG FileInfoClass);
static BOOLEAN  ShouldProcessCanaryAccess(_In_ PCFLT_RELATED_OBJECTS FltObjects, _Out_ PULONG ProcessId, _Out_ PEPROCESS* Process);

static FLT_PREOP_CALLBACK_STATUS HandleCanaryAccess(_In_ PCFLT_RELATED_OBJECTS FltObjects, ULONG IrpType);

FLT_PREOP_CALLBACK_STATUS MinifilterDriverPreSetInformationOperation(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID* CompletionContext);

extern const FLT_REGISTRATION FilterRegistration;


// ---- Volume DOS name resolution ----

/*
 * Resolve the DOS volume name (e.g. "C:") for a given FLT_VOLUME object.
 * Uses FltGetDiskDeviceObject and IoVolumeDeviceToDosName.
 * Must be called at IRQL <= APC_LEVEL.
 * Returns the number of WCHARs written (excluding the null terminator), or 0 on failure.
 */
static USHORT
GetVolumeDosName(_In_ PFLT_VOLUME Volume, _Out_writes_(BufferCount) WCHAR* Buffer, _In_ USHORT BufferCount)
{
    if ( !Volume || !Buffer || BufferCount < 3 )
        return 0;

    Buffer[0] = L'\0';

    PDEVICE_OBJECT diskDevice = nullptr;
    NTSTATUS st = FltGetDiskDeviceObject(Volume, &diskDevice);
    if ( !NT_SUCCESS(st) || !diskDevice )
        return 0;

    UNICODE_STRING dosName = {0};
    st = IoVolumeDeviceToDosName(diskDevice, &dosName);
    ObDereferenceObject(diskDevice);

    if ( !NT_SUCCESS(st) || dosName.Length == 0 )
    {
        if ( dosName.Buffer )
            ExFreePool(dosName.Buffer);
        return 0;
    }

    USHORT copyChars = dosName.Length / sizeof(WCHAR);
    if ( copyChars >= BufferCount )
        copyChars = BufferCount - 1;

    RtlCopyMemory(Buffer, dosName.Buffer, copyChars * sizeof(WCHAR));
    Buffer[copyChars] = L'\0';

    ExFreePool(dosName.Buffer);
    return copyChars;
}


// ---- Communication port callbacks ----

namespace Comms
{

// Convert a usermode event HANDLE to a kernel PKEVENT via ObReferenceObjectByHandle.
// The previous event reference (if any) is released atomically.
NTSTATUS
HandleIoSetEventPointer(PHANDLE pHandle)
{
    NTSTATUS Status = STATUS_UNSUCCESSFUL;
    HANDLE hEvent   = *pHandle;
    PKEVENT pKernelNotifEvent {nullptr};

    dbg(L"Lookup for handle 0x%lx", hEvent);

    Status = ::ObReferenceObjectByHandle(
        hEvent,
        EVENT_ALL_ACCESS,
        *ExEventObjectType,
        UserMode,
        (PVOID*)&pKernelNotifEvent,
        nullptr);
    if ( !NT_SUCCESS(Status) )
    {
        return Status;
    }

    dbg(L"Event handle set to 0x%x", hEvent);

    PVOID pOldEvent = InterlockedExchangePointer((PVOID*)&Context->ActivityEvent, (PVOID)pKernelNotifEvent);
    if ( pOldEvent )
    {
        ObDereferenceObject(pOldEvent);
    }

    return Status;
}

NTSTATUS
PortConnectCallback(
    PFLT_PORT ClientPort,
    PVOID ServerPortCookie,
    PVOID ConnectionContext,
    ULONG SizeOfContext,
    PVOID* ConnectionPortCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    UNREFERENCED_PARAMETER(ConnectionPortCookie);

    if ( Context->CommunicationClientPorts[0] )
    {
        return STATUS_ALREADY_REGISTERED;
    }

    info(L"New connection from %p", ClientPort);
    Context->CommunicationClientPorts[0] = ClientPort;
    *ConnectionPortCookie                = ClientPort;
    return STATUS_SUCCESS;
}


void
PortDisconnectCallback(PVOID ConnectionCookie)
{
    if ( (uptr)Context->CommunicationClientPorts[0] != (uptr)ConnectionCookie )
        return;

    ::FltCloseClientPort(Context->FilterHandle, &Context->CommunicationClientPorts[0]);
    Context->CommunicationClientPorts[0] = nullptr;
}

// IOCTL dispatch. Currently only SetActivityEvent (code 0x801) is handled.
NTSTATUS
PortMessageCallback(
    PVOID PortCookie,
    PVOID InputBuffer,
    ULONG InputBufferLength,
    PVOID OutputBuffer,
    ULONG OutputBufferLength,
    PULONG ReturnOutputBufferLength)
{
    NTSTATUS Status = STATUS_UNSUCCESSFUL;

    UNREFERENCED_PARAMETER(PortCookie);

    uptr cursor                     = (uptr)InputBuffer;
    ULONG ExpectedInputBufferLength = InputBufferLength;

    if ( ExpectedInputBufferLength < sizeof(u32) )
        return STATUS_BUFFER_TOO_SMALL;

    ExpectedInputBufferLength -= sizeof(u32);
    cursor += sizeof(u32);

    u32 code = *((u32*)InputBuffer);

    switch ( code )
    {
    case Comms::Ioctl::SetActivityEvent:
    {
        dbg(L"Handling Comms::Ioctl::SetActivityEvent");
        if ( ExpectedInputBufferLength < sizeof(HANDLE) )
            return STATUS_BUFFER_TOO_SMALL;

        ExpectedInputBufferLength -= sizeof(HANDLE);
        PHANDLE phEvent = (PHANDLE)cursor;
        cursor += sizeof(HANDLE);
        Status                    = HandleIoSetEventPointer(phEvent);
        *ReturnOutputBufferLength = 0;
        break;
    }

    default:
        return STATUS_INVALID_PARAMETER;
    }

    return Status;
}

} // namespace Comms


// ---- Shared memory queue: producer side ----

/*
 * Enqueue a detection event into the lock-free circular queue.
 *
 * Called from IRP pre-operation callbacks at IRQL <= APC_LEVEL.
 * Paged data (process name, file path, volume name) is copied into stack
 * buffers before the SEH block to prevent page faults at elevated IRQL.
 * KeSetEvent is safe up to DISPATCH_LEVEL and is guarded by IsUnloading
 * to prevent use-after-free during driver teardown.
 */
static NTSTATUS
NotifyUsermode(ULONG ProcessId, PCUNICODE_STRING FilePath, PFLT_VOLUME Volume, ULONG IrpMajorFunction, ULONG FileInfoClass)
{
    if ( !Context || !Context->SharedData )
    {
        return STATUS_UNSUCCESSFUL;
    }

    PEPROCESS Process = nullptr;
    NTSTATUS Status   = PsLookupProcessByProcessId(UlongToHandle(ProcessId), &Process);
    if ( !NT_SUCCESS(Status) )
    {
        return Status;
    }

    WCHAR filePathBuffer[128]   = {0};
    WCHAR processNameBuffer[64] = {0};
    WCHAR volumeDosName[8]      = {0};

    PUCHAR processName = PsGetProcessImageFileName(Process);
    if ( processName )
    {
        ANSI_STRING ansiString;
        UNICODE_STRING unicodeString;

        RtlInitAnsiString(&ansiString, (PCSTR)processName);
        unicodeString.Buffer        = processNameBuffer;
        unicodeString.Length        = 0;
        unicodeString.MaximumLength = sizeof(processNameBuffer);

        if ( !NT_SUCCESS(RtlAnsiStringToUnicodeString(&unicodeString, &ansiString, FALSE)) )
        {
            processNameBuffer[0] = L'\0';
        }
    }

    if ( FilePath && FilePath->Length > 0 )
    {
        size_t copyLen = min((size_t)(FilePath->Length / sizeof(WCHAR)), (size_t)127);
        if ( copyLen > 0 )
        {
            RtlCopyMemory(filePathBuffer, FilePath->Buffer, copyLen * sizeof(WCHAR));
        }
        filePathBuffer[copyLen] = L'\0';
    }

    if ( Volume && KeGetCurrentIrql() <= APC_LEVEL )
    {
        GetVolumeDosName(Volume, volumeDosName, sizeof(volumeDosName) / sizeof(WCHAR));
    }

    ObDereferenceObject(Process);

    if ( !Context || !Context->SharedData )
    {
        return STATUS_UNSUCCESSFUL;
    }

    NTSTATUS writeStatus = STATUS_UNSUCCESSFUL;
    __try
    {
        PCANARY_SHARED_QUEUE pQueue = (PCANARY_SHARED_QUEUE)Context->SharedData;

        LONG currentWrite = InterlockedIncrement(&pQueue->WritePos) - 1;

        if ( currentWrite < 0 )
        {
            // Integer overflow after 2^31 events; reset both positions.
            InterlockedExchange(&pQueue->WritePos, 0);
            InterlockedExchange(&pQueue->ReadPos, 0);
            writeStatus = STATUS_UNSUCCESSFUL;
            __leave;
        }

        LONG writeIndex = currentWrite % CANARY_QUEUE_SIZE;
        if ( writeIndex < 0 || writeIndex >= CANARY_QUEUE_SIZE )
        {
            writeStatus = STATUS_UNSUCCESSFUL;
            __leave;
        }

        // Track overflow; older events are silently overwritten.
        LONG currentRead = InterlockedOr(&pQueue->ReadPos, 0);
        if ( currentWrite - currentRead >= CANARY_QUEUE_SIZE )
        {
            InterlockedIncrement((LONG*)&pQueue->OverflowCount);
        }

        PCANARY_EVENT pEvent = &pQueue->Events[writeIndex];

        pEvent->SuspendedPid         = ProcessId;
        pEvent->IrpType              = IrpMajorFunction;
        pEvent->FileInformationClass = FileInfoClass;
        pEvent->SequenceNumber       = (ULONG)currentWrite;

        // CREATE / READ / SET_INFORMATION: resume after dump.
        // WRITE / CLEANUP: keep process suspended pending content verification.
        pEvent->NeedsResume = (IrpMajorFunction == IRP_MJ_READ ||
                               IrpMajorFunction == IRP_MJ_CREATE ||
                               IrpMajorFunction == IRP_MJ_SET_INFORMATION) ? 1 : 0;

        RtlCopyMemory(pEvent->ProcessName, processNameBuffer, sizeof(processNameBuffer));
        RtlCopyMemory(pEvent->CanaryFilePath, filePathBuffer, sizeof(filePathBuffer));
        RtlCopyMemory(pEvent->VolumeDosName, volumeDosName, sizeof(volumeDosName));
        KeQuerySystemTime(&pEvent->DetectionTime);

        InterlockedIncrement((LONG*)&pQueue->TotalDetections);
        InterlockedExchange(&pQueue->EventFlag, 1);

        if ( Context && !InterlockedOr((PLONG)&Context->IsUnloading, 0) && Context->ActivityEvent )
        {
            if ( KeGetCurrentIrql() <= DISPATCH_LEVEL )
            {
                KeSetEvent(Context->ActivityEvent, IO_NO_INCREMENT, FALSE);
            }
        }

        writeStatus = STATUS_SUCCESS;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        writeStatus = STATUS_UNSUCCESSFUL;
    }

    return writeStatus;
}


// ---- Driver entry and unload ----

NTSTATUS
DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    NTSTATUS Status = STATUS_UNSUCCESSFUL;
    OBJECT_ATTRIBUTES oa {};
    UNICODE_STRING name = RTL_CONSTANT_STRING(PORT_PATH_WIDE);
    PSECURITY_DESCRIPTOR sd {nullptr};

    dbg(L"Creating driver global context");
    Context = new GlobalContext();
    if ( !Context )
    {
        Status = STATUS_INSUFFICIENT_RESOURCES;
        goto Cleanup;
    }
    ok(L"Context created");
    Context->IsUnloading = 0;

    Context->DriverObject    = DriverObject;
    Context->FilePathPattern = RTL_CONSTANT_STRING(MAGIC_FILENAME_PATTERN);
    ok(L"Filtering for canary pattern: %wZ", &Context->FilePathPattern);

    Status = ::FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if ( !NT_SUCCESS(Status) )
    {
        err(L"FltBuildDefaultSecurityDescriptor() failed=%08X", Status);
        goto Cleanup;
    }

    InitializeObjectAttributes(&oa, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, nullptr, sd);

    Status = ::FltRegisterFilter(DriverObject, &FilterRegistration, &Context->FilterHandle);
    if ( !NT_SUCCESS(Status) )
    {
        err(L"FltRegisterFilter() failed=%08X", Status);
        goto Cleanup;
    }

    Status = ::FltCreateCommunicationPort(
        Context->FilterHandle,
        &Context->CommunicationServerPort,
        &oa,
        nullptr,
        Comms::PortConnectCallback,
        Comms::PortDisconnectCallback,
        Comms::PortMessageCallback,
        1);
    if ( !NT_SUCCESS(Status) )
    {
        err(L"FltCreateCommunicationPort() failed=%08X", Status);
        goto Cleanup;
    }

    Status = ::FltStartFiltering(Context->FilterHandle);
    if ( !NT_SUCCESS(Status) )
    {
        err(L"FltStartFiltering() failed=%08X", Status);
        goto Cleanup;
    }

    ok(L"Loaded fs filter %s", DEVICE_NAME);

    Status = InitializeSharedMemory();
    if ( !NT_SUCCESS(Status) )
    {
        err(L"InitializeSharedMemory() failed=%08x", Status);
        goto Cleanup;
    }

Cleanup:
    if ( sd )
    {
        ::FltFreeSecurityDescriptor(sd);
    }

    if ( !NT_SUCCESS(Status) )
    {
        Context->Cleanup();
        delete Context;
    }

    return Status;
}

/*
 * Create a named section and map it into system address space.
 * MmMapViewInSystemSpace is used because IRP callbacks fire in arbitrary
 * process contexts; system space is accessible from all of them.
 * SEC_NOCACHE bypasses the cache manager for consistent cross-context reads.
 * The kernel initializes all queue fields; usermode must not reset them.
 */
static NTSTATUS
InitializeSharedMemory()
{
    NTSTATUS Status;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING sectionName = RTL_CONSTANT_STRING(SHARED_SECTION_NAME);
    LARGE_INTEGER maxSize;
    maxSize.QuadPart                         = SHARED_MEMORY_SIZE;
    PSECURITY_DESCRIPTOR pSecurityDescriptor = NULL;

    Status = FltBuildDefaultSecurityDescriptor(&pSecurityDescriptor, GENERIC_ALL);
    if ( !NT_SUCCESS(Status) )
    {
        err(L"FltBuildDefaultSecurityDescriptor failed: %08X", Status);
        return Status;
    }

    InitializeObjectAttributes(&oa, &sectionName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, pSecurityDescriptor);

    Status = ZwCreateSection(
        &Context->SharedMemorySectionHandle,
        SECTION_ALL_ACCESS,
        &oa,
        &maxSize,
        PAGE_READWRITE,
        SEC_COMMIT | SEC_NOCACHE,
        NULL);

    if ( pSecurityDescriptor )
    {
        FltFreeSecurityDescriptor(pSecurityDescriptor);
    }

    if ( !NT_SUCCESS(Status) )
    {
        err(L"ZwCreateSection failed: %08X", Status);
        return Status;
    }

    PVOID pSectionObject = NULL;
    Status = ObReferenceObjectByHandle(
        Context->SharedMemorySectionHandle,
        SECTION_ALL_ACCESS, NULL, KernelMode,
        &pSectionObject, NULL);

    if ( !NT_SUCCESS(Status) )
    {
        err(L"ObReferenceObjectByHandle failed: %08X", Status);
        ZwClose(Context->SharedMemorySectionHandle);
        return Status;
    }

    SIZE_T viewSize     = SHARED_MEMORY_SIZE;
    PVOID systemAddress = NULL;

    Status = MmMapViewInSystemSpace(pSectionObject, &systemAddress, &viewSize);
    if ( !NT_SUCCESS(Status) )
    {
        err(L"MmMapViewInSystemSpace failed: %08X", Status);
        ObDereferenceObject(pSectionObject);
        ZwClose(Context->SharedMemorySectionHandle);
        return Status;
    }

    ok(L"Shared memory mapped at %p", systemAddress);

    Context->SharedMemoryKernelVa = systemAddress;
    Context->SharedData           = (PCANARY_SHARED_DATA)systemAddress;
    Context->SectionVa            = pSectionObject;

    RtlZeroMemory(Context->SharedData, SHARED_MEMORY_SIZE);
    PCANARY_SHARED_QUEUE pQueue = (PCANARY_SHARED_QUEUE)Context->SharedData;
    pQueue->WritePos        = 0;
    pQueue->ReadPos         = 0;
    pQueue->EventFlag       = 0;
    pQueue->TotalDetections = 0;
    pQueue->OverflowCount   = 0;
    pQueue->LastError       = 0;

    KeInitializeSpinLock(&Context->SharedMemoryLock);
    ok(L"Shared memory initialized");
    return STATUS_SUCCESS;
}

/*
 * Unload sequence (order is critical):
 *   1) Set IsUnloading  - prevents new NotifyUsermode calls.
 *   2) Close comm port  - rejects new client connections.
 *   3) Unregister filter - stops IRP delivery.
 *   4) Unmap shared memory - releases the kernel virtual address.
 *   5) Dereference section object and close the handle.
 *   6) Release the activity event reference.
 *   7) Delete the context.
 */
NTSTATUS
MinifilterDriverUnload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    if ( !Context )
        return STATUS_SUCCESS;

    if ( InterlockedExchange(&Context->IsUnloading, 1) == 1 )
        return STATUS_SUCCESS;

    ok(L"Unloading driver...");

    if ( Context->CommunicationServerPort )
    {
        FltCloseCommunicationPort(Context->CommunicationServerPort);
        Context->CommunicationServerPort = nullptr;
    }

    if ( Context->FilterHandle )
    {
        FltUnregisterFilter(Context->FilterHandle);
        Context->FilterHandle = nullptr;
    }

    if ( Context->SharedMemoryKernelVa )
    {
        MmUnmapViewInSystemSpace(Context->SharedMemoryKernelVa);
        Context->SharedMemoryKernelVa = nullptr;
    }

    if ( Context->SectionVa )
    {
        ObDereferenceObject(Context->SectionVa);
        Context->SectionVa = nullptr;
    }

    if ( Context->SharedMemorySectionHandle )
    {
        ZwClose(Context->SharedMemorySectionHandle);
        Context->SharedMemorySectionHandle = nullptr;
    }

    if ( Context->ActivityEvent )
    {
        ObDereferenceObject(Context->ActivityEvent);
        Context->ActivityEvent = nullptr;
    }

    Context->SharedData                  = nullptr;
    Context->CommunicationClientPorts[0] = nullptr;

    delete Context;
    Context = nullptr;
    ok(L"Driver unloaded");
    return STATUS_SUCCESS;
}


// ---- Canary file access detection ----

// Returns TRUE if the current IRP targets a canary file in a non-system thread.
static BOOLEAN
ShouldProcessCanaryAccess(_In_ PCFLT_RELATED_OBJECTS FltObjects, _Out_ PULONG ProcessId, _Out_ PEPROCESS* Process)
{
    if ( !Context || !FltObjects || !FltObjects->FileObject )
        return FALSE;

    if ( PsIsSystemThread(PsGetCurrentThread()) )
        return FALSE;

    const auto* fo = FltObjects->FileObject;
    if ( fo->FileName.Length == 0 )
        return FALSE;

    *Process   = PsGetCurrentProcess();
    *ProcessId = HandleToUlong(PsGetCurrentProcessId());

    return FsRtlIsNameInExpression(&Context->FilePathPattern, &fo->FileName, TRUE, NULL);
}


// ---- IRP pre-operation callbacks ----

// Shared handler for CREATE, READ, WRITE, and CLEANUP: detect canary access and enqueue an event.
static FLT_PREOP_CALLBACK_STATUS
HandleCanaryAccess(_In_ PCFLT_RELATED_OBJECTS FltObjects, ULONG IrpType)
{
    PEPROCESS Process;
    ULONG ProcessId;

    if ( !ShouldProcessCanaryAccess(FltObjects, &ProcessId, &Process) )
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    NotifyUsermode(ProcessId, &FltObjects->FileObject->FileName, FltObjects->Volume, IrpType, 0);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

// Thin wrappers required because the filter manager stores distinct function pointers per IRP type.

FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreCreateOperation(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(CompletionContext);
    return HandleCanaryAccess(FltObjects, IRP_MJ_CREATE);
}

FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreReadOperation(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(CompletionContext);
    return HandleCanaryAccess(FltObjects, IRP_MJ_READ);
}

// PRE-WRITE: the write is allowed to proceed; usermode verifies content afterwards.
// If canary bytes were modified, the process remains suspended.
FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreWriteOperation(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(CompletionContext);
    return HandleCanaryAccess(FltObjects, IRP_MJ_WRITE);
}

// PRE-CLEANUP: catches memory-mapped writes that are flushed on handle close.
FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreCleanupOperation(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(CompletionContext);
    return HandleCanaryAccess(FltObjects, IRP_MJ_CLEANUP);
}

// PRE-SET_INFORMATION: blocks DELETE and RENAME at kernel level by returning ACCESS_DENIED
// before the IRP reaches the filesystem. RENAME is logged but not blocked.
FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreSetInformationOperation(
    _Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(CompletionContext);

    PEPROCESS Process;
    ULONG ProcessId;

    if ( !ShouldProcessCanaryAccess(FltObjects, &ProcessId, &Process) )
        return FLT_PREOP_SUCCESS_NO_CALLBACK;

    FILE_INFORMATION_CLASS FileInfoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    const PUNICODE_STRING pFileName      = &FltObjects->FileObject->FileName;

    if ( FileInfoClass == FileDispositionInformation || FileInfoClass == FileDispositionInformationEx )
    {
        NotifyUsermode(ProcessId, pFileName, FltObjects->Volume, IRP_MJ_SET_INFORMATION, FileInfoClass);
        Data->IoStatus.Status      = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    if ( FileInfoClass == FileRenameInformation || FileInfoClass == FileRenameInformationEx )
    {
        NotifyUsermode(ProcessId, pFileName, FltObjects->Volume, IRP_MJ_SET_INFORMATION, FileInfoClass);
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

NTSTATUS
MinifilterDriverInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType, _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    UNREFERENCED_PARAMETER(VolumeFilesystemType);
    return STATUS_SUCCESS;
}


// ---- Filter registration ----

const FLT_OPERATION_REGISTRATION Callbacks[] = {
    {IRP_MJ_CREATE,          0, MinifilterDriverPreCreateOperation, nullptr},
    {IRP_MJ_READ,            0, MinifilterDriverPreReadOperation, nullptr},
    {IRP_MJ_WRITE,           0, MinifilterDriverPreWriteOperation, nullptr},
    {IRP_MJ_CLEANUP,         0, MinifilterDriverPreCleanupOperation, nullptr},
    {IRP_MJ_SET_INFORMATION, 0, MinifilterDriverPreSetInformationOperation, nullptr},
    {IRP_MJ_OPERATION_END}};

const FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    nullptr,
    Callbacks,
    MinifilterDriverUnload,
    MinifilterDriverInstanceSetup,
    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr
};
