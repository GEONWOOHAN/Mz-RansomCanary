#include "MinifilterDriver.hpp"

#include "../Common/Log.hpp"
#include "../Common/SharedMemory.hpp"
#include "../Common/Utils.hpp"


#pragma prefast(disable : __WARNING_ENCODE_MEMBER_FUNCTION_POINTER, "Not valid for kernel mode drivers")

#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, DriverEntry)
#pragma alloc_text(PAGE, MinifilterDriverUnload)
#pragma alloc_text(PAGE, MinifilterDriverInstanceSetup)
#endif

#define MAGIC_FILENAME_PATTERN L"*\\MZCOMPANY.*" // 모든 확장자 커버 ex) .jpg .doc .xlsx

GlobalContext* Context {nullptr};

// Function declarations

FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreReadOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext);

FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreWriteOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext);

FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreCleanupOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext);

FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreCreateOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext);

FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreSetInformationOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext);

static NTSTATUS
InitializeSharedMemory();
static NTSTATUS
NotifyUsermode(ULONG ProcessId, PCUNICODE_STRING FilePath, ULONG IrpMajorFunction, ULONG FileInfoClass);
static BOOLEAN
ShouldProcessCanaryAccess(_In_ PCFLT_RELATED_OBJECTS FltObjects, _Out_ PULONG ProcessId, _Out_ PEPROCESS* Process);

extern const FLT_REGISTRATION FilterRegistration;

namespace Comms
{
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

    // TODO (maybe) handle multiple clients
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

// Usermode에 Dump 알림만 하는 함수
static NTSTATUS
NotifyUsermode(ULONG ProcessId, PCUNICODE_STRING FilePath, ULONG IrpMajorFunction, ULONG FileInfoClass)
{
    if ( !Context || !Context->SharedData )
    {
        return STATUS_UNSUCCESSFUL;
    }

    // 핸들 없이 바로 EPROCESS 획득 (최소 권한)
    PEPROCESS Process = nullptr;
    NTSTATUS Status   = PsLookupProcessByProcessId(UlongToHandle(ProcessId), &Process);
    if ( !NT_SUCCESS(Status) )
    {
        return Status;
    }
    // *** SPINLOCK 획득 전에 PAGED MEMORY 데이터 복사 (BSOD 방지) ***
    WCHAR filePathBuffer[128]   = {0};
    WCHAR processNameBuffer[64] = {0};

    // 프로세스 이름 복사 (PASSIVE_LEVEL에서)
    PUCHAR processName = PsGetProcessImageFileName(Process);
    if ( processName )
    {
        // 커널 모드에서 ANSI to Unicode 변환 (RtlAnsiStringToUnicodeString 사용)
        ANSI_STRING ansiString;
        UNICODE_STRING unicodeString;

        RtlInitAnsiString(&ansiString, (PCSTR)processName);
        unicodeString.Buffer        = processNameBuffer;
        unicodeString.Length        = 0;
        unicodeString.MaximumLength = sizeof(processNameBuffer);

        NTSTATUS status = RtlAnsiStringToUnicodeString(&unicodeString, &ansiString, FALSE);
        if ( !NT_SUCCESS(status) )
        {
            // 실패 시 빈 문자열
            processNameBuffer[0] = L'\0';
        }
    }

    // 파일 경로 복사
    if ( FilePath && FilePath->Length > 0 )
    {
        // 버퍼 크기 제한: 128 WCHAR (127 + null terminator)
        size_t maxCopyLen   = 127;
        size_t availableLen = FilePath->Length / sizeof(WCHAR);
        size_t copyLen      = min(availableLen, maxCopyLen);

        if ( copyLen > 0 )
        {
            RtlCopyMemory(filePathBuffer, FilePath->Buffer, copyLen * sizeof(WCHAR));
        }
        filePathBuffer[copyLen] = L'\0';
    }

    ObDereferenceObject(Process);

    // *** Null 체크 (초기화 전 접근 방지) ***
    if ( !Context || !Context->SharedData )
    {
        return STATUS_UNSUCCESSFUL;
    }

    // *** Paged memory 접근 보호 (DISPATCH_LEVEL에서 안전) ***
    NTSTATUS writeStatus = STATUS_UNSUCCESSFUL;
    __try
    {
        // *** Lock-free queue (Spinlock 제거 - IRQL 문제 해결) ***
        PCANARY_SHARED_QUEUE pQueue = (PCANARY_SHARED_QUEUE)Context->SharedData;

        // 큐에 쓸 위치 계산 - Atomic increment
        LONG currentWrite = InterlockedIncrement(&pQueue->WritePos) - 1;

        // 안전한 모듈로 연산 (음수 방지)
        LONG writeIndex;
        if ( currentWrite >= 0 )
        {
            writeIndex = currentWrite % CANARY_QUEUE_SIZE;
        }
        else
        {
            // WritePos가 오버플로우 (2^31 초과) - 리셋
            InterlockedExchange(&pQueue->WritePos, 0);
            InterlockedExchange(&pQueue->ReadPos, 0);
            writeStatus = STATUS_UNSUCCESSFUL;
            __leave;
        }

        // 경계 검사
        if ( writeIndex < 0 || writeIndex >= CANARY_QUEUE_SIZE )
        {
            writeStatus = STATUS_UNSUCCESSFUL;
            __leave;
        }

        // 큐 오버플로우 체크 (통계만) - Atomic read로 변경
        LONG currentRead = InterlockedOr(&pQueue->ReadPos, 0);
        LONG queueUsed   = currentWrite - currentRead;
        if ( queueUsed >= CANARY_QUEUE_SIZE )
        {
            // 큐가 가득 찬 경우 통계만 기록 (이벤트 덮어쓰기)
            InterlockedIncrement((LONG*)&pQueue->OverflowCount);
        }

        // 이벤트 데이터 쓰기
        PCANARY_EVENT pEvent = &pQueue->Events[writeIndex];

        pEvent->SuspendedPid         = ProcessId;
        pEvent->IrpType              = IrpMajorFunction;
        pEvent->FileInformationClass = FileInfoClass;
        pEvent->NeedsResume          = (IrpMajorFunction == IRP_MJ_READ || IrpMajorFunction == IRP_MJ_CREATE ||
                               IrpMajorFunction == IRP_MJ_SET_INFORMATION) ?
                                           1 :
                                           0;
        pEvent->SequenceNumber       = (ULONG)currentWrite;

        RtlCopyMemory(pEvent->ProcessName, processNameBuffer, sizeof(processNameBuffer));
        RtlCopyMemory(pEvent->CanaryFilePath, filePathBuffer, sizeof(filePathBuffer));
        KeQuerySystemTime(&pEvent->DetectionTime);

        // 통계 증가
        InterlockedIncrement((LONG*)&pQueue->TotalDetections);
        InterlockedExchange(&pQueue->EventFlag, 1);

        // ActivityEvent 시그널 (KeSetEvent는 DISPATCH_LEVEL까지 안전)
        // IsUnloading 체크 추가 (use-after-free 방지)
        if ( Context && !InterlockedOr((PLONG)&Context->IsUnloading, 0) && Context->ActivityEvent )
        {
            KIRQL irql = KeGetCurrentIrql();
            if ( irql <= DISPATCH_LEVEL )
            {
                KeSetEvent(Context->ActivityEvent, IO_NO_INCREMENT, FALSE);
            }
            // IRQL > DISPATCH_LEVEL인 경우 이벤트 시그널 불가
        }

        writeStatus = STATUS_SUCCESS;
    }
    __except (EXCEPTION_EXECUTE_HANDLER)
    {
        // Page fault 발생 (DISPATCH_LEVEL에서 paged memory 접근)
        // 조용히 실패 (로깅하면 또 page fault 발생 가능)
        writeStatus = STATUS_UNSUCCESSFUL;
    }

    return writeStatus;
}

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

    Context->DriverObject = DriverObject;
    ok(L"DriverObject saved at %p", DriverObject);

    Context->FilePathPattern = RTL_CONSTANT_STRING(MAGIC_FILENAME_PATTERN);
    ok(L"Filtering operations for canary file pattern: %wZ", &Context->FilePathPattern);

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
        err(L"InitializeSharedMemory() failed = %08x", Status);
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
        ok(L"Context deleted");
    }

    return Status;
}

static NTSTATUS
InitializeSharedMemory()
{
    NTSTATUS Status;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING sectionName = RTL_CONSTANT_STRING(SHARED_SECTION_NAME);
    LARGE_INTEGER maxSize;
    maxSize.QuadPart                         = SHARED_MEMORY_SIZE;
    PSECURITY_DESCRIPTOR pSecurityDescriptor = NULL;

    // 보안 설명자 생성
    Status = FltBuildDefaultSecurityDescriptor(&pSecurityDescriptor, GENERIC_ALL);
    if ( !NT_SUCCESS(Status) )
    {
        err(L"FltBuildDefaultSecurityDescriptor failed: %08X", Status);
        return Status;
    }

    // Section 생성
    InitializeObjectAttributes(&oa, &sectionName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, pSecurityDescriptor);

    Status = ZwCreateSection(
        &Context->SharedMemorySectionHandle,
        SECTION_ALL_ACCESS,
        &oa,
        &maxSize,
        PAGE_READWRITE,
        SEC_COMMIT | SEC_NOCACHE, // SEC_NOCACHE 추가 (캐시 우회)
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

    // *** 핵심: MmMapViewInSystemSpace 사용 ***
    // 시스템 주소 공간에 매핑 (모든 프로세스 컨텍스트에서 접근 가능)
    PVOID pSectionObject = NULL;
    Status               = ObReferenceObjectByHandle(
        Context->SharedMemorySectionHandle,
        SECTION_ALL_ACCESS,
        NULL,
        KernelMode,
        &pSectionObject,
        NULL);

    if ( !NT_SUCCESS(Status) )
    {
        err(L"ObReferenceObjectByHandle failed: %08X", Status);
        ZwClose(Context->SharedMemorySectionHandle);
        return Status;
    }

    ok(L"Section Object obtained at %p", pSectionObject);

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

    ok(L"Section mapped in system space at %p (accessible from ALL contexts!)", systemAddress);

    // 저장
    Context->SharedMemoryKernelVa = systemAddress;
    Context->SharedData           = (PCANARY_SHARED_DATA)systemAddress;
    Context->SectionVa            = pSectionObject; // Section Object 저장 (나중에 ObDereferenceObject 필요)

    // 초기화
    RtlZeroMemory(Context->SharedData, SHARED_MEMORY_SIZE);

    // 큐 포인터 초기화
    PCANARY_SHARED_QUEUE pQueue = (PCANARY_SHARED_QUEUE)Context->SharedData;
    pQueue->WritePos            = 0;
    pQueue->ReadPos             = 0;
    pQueue->EventFlag           = 0;
    pQueue->TotalDetections     = 0;
    pQueue->OverflowCount       = 0;
    pQueue->LastError           = 0;

    // Spinlock 초기화 (동시 접근 방지)
    KeInitializeSpinLock(&Context->SharedMemoryLock);
    ok(L"Shared memory spinlock initialized");

    ok(L"Shared memory initialization complete - accessible from all process contexts!");
    return STATUS_SUCCESS;
}

NTSTATUS
MinifilterDriverUnload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    if ( !Context )
    {
        return STATUS_SUCCESS;
    }

    if ( InterlockedExchange(&Context->IsUnloading, 1) == 1 )
    {
        return STATUS_SUCCESS;
    }

    ok(L"Unloading driver...");

    // IsUnloading 플래그가 이미 설정되었으므로 NotifyUsermode에서 새로운 IRP 처리가 차단됨
    // FltUnregisterFilter가 호출되면 필터는 자동으로 새로운 IRP를 받지 않게 됨

    if ( Context->CommunicationServerPort )
    {
        FltCloseCommunicationPort(Context->CommunicationServerPort);
        Context->CommunicationServerPort = nullptr;
        ok(L"Communication server port closed");
    }

    if ( Context->FilterHandle )
    {
        FltUnregisterFilter(Context->FilterHandle);
        Context->FilterHandle = nullptr;
        ok(L"Filter unregistered");
    }

    if ( Context->SharedMemoryKernelVa )
    {
        MmUnmapViewInSystemSpace(Context->SharedMemoryKernelVa);
        Context->SharedMemoryKernelVa = nullptr;
        ok(L"Shared memory unmapped");
    }

    if ( Context->SectionVa )
    {
        ObDereferenceObject(Context->SectionVa);
        Context->SectionVa = nullptr;
        ok(L"Section object dereferenced");
    }

    if ( Context->SharedMemorySectionHandle )
    {
        ZwClose(Context->SharedMemorySectionHandle);
        Context->SharedMemorySectionHandle = nullptr;
        ok(L"Shared memory section closed");
    }

    // ActivityEvent를 먼저 정리하여 NotifyUsermode에서 더 이상 시그널하지 않도록 함
    if ( Context->ActivityEvent )
    {
        ObDereferenceObject(Context->ActivityEvent);
        Context->ActivityEvent = nullptr;
        ok(L"Activity event object dereferenced");
    }

    // SharedData를 마지막에 null로 설정 (이미 ActivityEvent가 null이므로 안전)
    Context->SharedData = nullptr;

    if ( Context->CommunicationClientPorts[0] )
    {
        Context->CommunicationClientPorts[0] = nullptr;
        ok(L"Communication client port pointer nulled");
    }

    delete Context;
    Context = nullptr;
    ok(L"Context deleted");
    ok(L"Driver unloaded successfully");
    return STATUS_SUCCESS;
}


FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreWriteOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(CompletionContext);

    PEPROCESS Process;
    ULONG ProcessId;

    if ( !ShouldProcessCanaryAccess(FltObjects, &ProcessId, &Process) )
    {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    const PUNICODE_STRING pFileName = &FltObjects->FileObject->FileName;
    // 드라이버 로그 출력 제거 (사용자 모드에서 처리 및 로그 출력)
    // PUCHAR processName = (PUCHAR)PsGetProcessImageFileName(Process);
    // ok(L"[PRE-WRITE] Canary file write detected! Process='%s' PID=%lu File='%wZ'", ...);

    // Usermode에 알림 (suspend + verify + conditional resume)
    // Usermode가 파일 내용 검증 후 변경되었으면 영구 suspend
    NotifyUsermode(ProcessId, pFileName, IRP_MJ_WRITE, 0);

    // Write 허용 (usermode가 검증)
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreCleanupOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(CompletionContext);

    PEPROCESS Process;
    ULONG ProcessId;

    if ( !ShouldProcessCanaryAccess(FltObjects, &ProcessId, &Process) )
    {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    const PUNICODE_STRING pFileName = &FltObjects->FileObject->FileName;
    // 드라이버 로그 출력 제거 (사용자 모드에서 처리 및 로그 출력)
    // PUCHAR processName = (PUCHAR)PsGetProcessImageFileName(Process);
    // ok(L"[CLEANUP] Canary file cleanup! Process='%s' PID=%lu File='%wZ'", ...);

    NotifyUsermode(ProcessId, pFileName, IRP_MJ_CLEANUP, 0);

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}
NTSTATUS
MinifilterDriverInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    UNREFERENCED_PARAMETER(VolumeFilesystemType);

    return STATUS_SUCCESS;
}


FLT_PREOP_CALLBACK_STATUS
MinifilterDriverDefaultCallback(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{

    const PUNICODE_STRING pFilename = &FltObjects->FileObject->FileName;
    ok(L"IRP=%lu, File='%wZ'", Data->Iopb->MajorFunction, pFilename);

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}


FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreReadOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Data);

    PEPROCESS Process;
    ULONG ProcessId;

    if ( !ShouldProcessCanaryAccess(FltObjects, &ProcessId, &Process) )
    {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    const PUNICODE_STRING pFileName = &FltObjects->FileObject->FileName;
    // 드라이버 로그 출력 제거 (사용자 모드에서 처리 및 로그 출력)
    // PUCHAR processName = (PUCHAR)PsGetProcessImageFileName(Process);
    // ok(L"[READ] Canary file read detected! Process='%s' PID=%lu File='%wZ'", ...);

    NotifyUsermode(ProcessId, pFileName, IRP_MJ_READ, 0);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreCreateOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Data);

    PEPROCESS Process;
    ULONG ProcessId;

    if ( !ShouldProcessCanaryAccess(FltObjects, &ProcessId, &Process) )
    {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    const PUNICODE_STRING pFileName = &FltObjects->FileObject->FileName;
    // 드라이버 로그 출력 제거 (사용자 모드에서 처리 및 로그 출력)
    // PUCHAR processName = (PUCHAR)PsGetProcessImageFileName(Process);
    // ok(L"[CREATE] Canary file create/open detected! Process='%s' PID=%lu File='%wZ'", ...);

    NotifyUsermode(ProcessId, pFileName, IRP_MJ_CREATE, 0);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
MinifilterDriverPreSetInformationOperation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(CompletionContext);

    PEPROCESS Process;
    ULONG ProcessId;

    if ( !ShouldProcessCanaryAccess(FltObjects, &ProcessId, &Process) )
    {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    FILE_INFORMATION_CLASS FileInfoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    const PUNICODE_STRING pFileName      = &FltObjects->FileObject->FileName;
    PUCHAR processName                   = (PUCHAR)PsGetProcessImageFileName(Process);

    if ( FileInfoClass == FileDispositionInformation || FileInfoClass == FileDispositionInformationEx )
    {
        // DELETE 차단은 중요한 이벤트이므로 로그 유지 (드라이버 로그는 커널 디버거에서만 보임)
        // 사용자 모드에서 처리 및 로그 출력
        NotifyUsermode(ProcessId, pFileName, IRP_MJ_SET_INFORMATION, FileInfoClass);

        // **DELETE 차단**
        Data->IoStatus.Status      = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    if ( FileInfoClass == FileRenameInformation || FileInfoClass == FileRenameInformationEx )
    {
        // 드라이버 로그 출력 제거 (사용자 모드에서 처리 및 로그 출력)
        // ok(L"[RENAME] Canary file rename detected! Process='%s' PID=%lu File='%wZ'", ...);

        NotifyUsermode(ProcessId, pFileName, IRP_MJ_SET_INFORMATION, FileInfoClass);
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static BOOLEAN
ShouldProcessCanaryAccess(_In_ PCFLT_RELATED_OBJECTS FltObjects, _Out_ PULONG ProcessId, _Out_ PEPROCESS* Process)
{
    if ( PsIsSystemThread(PsGetCurrentThread()) )
    {
        return FALSE;
    }

    // 2. 프로세스 정보 가져오기
    *Process   = PsGetCurrentProcess();
    *ProcessId = HandleToUlong(PsGetCurrentProcessId());

    // 5. 파일 이름 매칭
    const PUNICODE_STRING pFileName = &FltObjects->FileObject->FileName;
    if ( FsRtlIsNameInExpression(&Context->FilePathPattern, pFileName, TRUE, NULL) == FALSE )
    {
        return FALSE;
    }

    return TRUE;
}


const FLT_OPERATION_REGISTRATION Callbacks[] = {
    {IRP_MJ_CREATE, 0, MinifilterDriverPreCreateOperation, nullptr},
    {IRP_MJ_READ, 0, MinifilterDriverPreReadOperation, nullptr},       // 파일 읽기 감지
    {IRP_MJ_WRITE, 0, MinifilterDriverPreWriteOperation, nullptr},     // 파일 쓰기 감지 (PRE로 변경)
    {IRP_MJ_CLEANUP, 0, MinifilterDriverPreCleanupOperation, nullptr}, // Memory-mapped 파일 변경 감지
    {IRP_MJ_SET_INFORMATION, 0, MinifilterDriverPreSetInformationOperation, nullptr},

    {IRP_MJ_OPERATION_END}};

const FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),      // Size
    FLT_REGISTRATION_VERSION,      // Version
    0,                             // Flags
    nullptr,                       // Context
    Callbacks,                     // Operation callbacks
    MinifilterDriverUnload,        // MiniFilterUnload
    MinifilterDriverInstanceSetup, // InstanceSetup
    nullptr,                       // InstanceQueryTeardown
    nullptr,                       // InstanceTeardownStart
    nullptr,                       // InstanceTeardownComplete
    nullptr,                       // GenerateFileName
    nullptr,                       // GenerateDestinationFileName
    nullptr                        // NormalizeNameComponent
};
