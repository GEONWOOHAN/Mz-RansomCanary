#include <ntifs.h>
#include <ntdef.h>
#include <ntstrsafe.h>
#include "CryptoNotify.h"
#include <ntddk.h>
#include <wdm.h>
#include <bcrypt.h>
#pragma comment(lib, "CNG.lib")

// ====================== 전역 변수 ======================
LIST_ENTRY g_NotificationList;
FAST_MUTEX g_NotificationMutex;
PIRP g_PendingIrp = NULL;
PDEVICE_OBJECT g_DeviceObject = NULL;
UNICODE_STRING g_SymbolicLinkName;

// ====================== PEB 및 관련 구조체 정의 ======================
typedef struct _UNICODE_STRING_CUSTOM {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING_CUSTOM, * PUNICODE_STRING_CUSTOM;

typedef struct _RTL_USER_PROCESS_PARAMETERS {
    ULONG MaximumLength;
    ULONG Length;
    ULONG Flags;
    ULONG DebugFlags;
    PVOID ConsoleHandle;
    ULONG ConsoleFlags;
    PVOID StandardInput;
    PVOID StandardOutput;
    PVOID StandardError;
    UNICODE_STRING_CUSTOM CurrentDirectory;
    PVOID CurrentDirectoryHandle;
    UNICODE_STRING_CUSTOM DllPath;
    UNICODE_STRING_CUSTOM ImagePathName;
    UNICODE_STRING_CUSTOM CommandLine;
    PVOID Environment;
    ULONG StartingX;
    ULONG StartingY;
    ULONG CountX;
    ULONG CountY;
    ULONG CountCharsX;
    ULONG CountCharsY;
    ULONG FillAttribute;
    ULONG WindowFlags;
    ULONG ShowWindowFlags;
    UNICODE_STRING_CUSTOM WindowTitle;
    UNICODE_STRING_CUSTOM DesktopInfo;
    UNICODE_STRING_CUSTOM ShellInfo;
    UNICODE_STRING_CUSTOM RuntimeData;
} RTL_USER_PROCESS_PARAMETERS, * PRTL_USER_PROCESS_PARAMETERS;

typedef struct _PEB_LDR_DATA {
    ULONG Length;
    BOOLEAN Initialized;
    PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
} PEB_LDR_DATA, * PPEB_LDR_DATA;

typedef struct _PEB {
    BOOLEAN InheritedAddressSpace;
    BOOLEAN ReadImageFileExecOptions;
    BOOLEAN BeingDebugged;
    BOOLEAN SpareBool;
    PVOID Mutant;
    PVOID ImageBaseAddress;
    PPEB_LDR_DATA Ldr;
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters;
    PVOID SubSystemData;
    PVOID ProcessHeap;
    PVOID FastPebLock;
    PVOID AtlThunkSListPtr;
    PVOID IFEOKey;
    ULONG CrossProcessFlags;
    PVOID KernelCallbackTable;
    ULONG SystemReserved;
    ULONG AtlThunkSListPtr32;
    PVOID ApiSetMap;
    ULONG TlsExpansionCounter;
    PVOID TlsBitmap;
    ULONG TlsBitmapBits[2];
    PVOID ReadOnlySharedMemoryBase;
    PVOID ReadOnlySharedMemoryHeap;
    PVOID* ReadOnlyStaticServerData;
    PVOID AnsiCodePageData;
    PVOID OemCodePageData;
    PVOID UnicodeCaseTableData;
    ULONG NumberOfProcessors;
    ULONG NtGlobalFlag;
    LARGE_INTEGER CriticalSectionTimeout;
    SIZE_T HeapSegmentReserve;
    SIZE_T HeapSegmentCommit;
    SIZE_T HeapDeCommitTotalFreeThreshold;
    SIZE_T HeapDeCommitFreeBlockThreshold;
    ULONG NumberOfHeaps;
    ULONG MaximumNumberOfHeaps;
    PVOID* ProcessHeaps;
    PVOID GdiSharedHandleTable;
    PVOID ProcessStarterHelper;
    ULONG GdiDCAttributeList;
    PVOID LoaderLock;
    ULONG OSMajorVersion;
    ULONG OSMinorVersion;
    ULONG OSBuildNumber;
    ULONG OSPlatformId;
    ULONG ImageSubsystem;
    ULONG ImageSubsystemMajorVersion;
    ULONG ImageSubsystemMinorVersion;
    SIZE_T ImageProcessAffinityMask;
    ULONG* GdiHandleBuffer;
} PEB, * PPEB;

// (기존 PE 구조체 정의, CryptoDLLs, CryptoAPIs, 유틸, 파서, ParseExportTable, 모두 그대로 유지)
typedef struct _IMAGE_DOS_HEADER {
    USHORT e_magic;
    USHORT e_cblp;
    USHORT e_cp;
    USHORT e_crlc;
    USHORT e_cparhdr;
    USHORT e_minalloc;
    USHORT e_maxalloc;
    USHORT e_ss;
    USHORT e_sp;
    USHORT e_csum;
    USHORT e_ip;
    USHORT e_cs;
    USHORT e_lfarlc;
    USHORT e_ovno;
    USHORT e_res[4];
    USHORT e_oemid;
    USHORT e_oeminfo;
    USHORT e_res2[10];
    LONG   e_lfanew;
} IMAGE_DOS_HEADER, * PIMAGE_DOS_HEADER;

#define IMAGE_DOS_SIGNATURE                 0x5A4D
#define IMAGE_NT_SIGNATURE                  0x00004550
#define IMAGE_DIRECTORY_ENTRY_EXPORT        0
#define IMAGE_NUMBEROF_DIRECTORY_ENTRIES    16

typedef struct _IMAGE_FILE_HEADER {
    USHORT  Machine;
    USHORT  NumberOfSections;
    ULONG   TimeDateStamp;
    ULONG   PointerToSymbolTable;
    ULONG   NumberOfSymbols;
    USHORT  SizeOfOptionalHeader;
    USHORT  Characteristics;
} IMAGE_FILE_HEADER, * PIMAGE_FILE_HEADER;

typedef struct _IMAGE_DATA_DIRECTORY {
    ULONG   VirtualAddress;
    ULONG   Size;
} IMAGE_DATA_DIRECTORY, * PIMAGE_DATA_DIRECTORY;

typedef struct _IMAGE_OPTIONAL_HEADER32 {
    USHORT      Magic;
    UCHAR       MajorLinkerVersion;
    UCHAR       MinorLinkerVersion;
    ULONG       SizeOfCode;
    ULONG       SizeOfInitializedData;
    ULONG       SizeOfUninitializedData;
    ULONG       AddressOfEntryPoint;
    ULONG       BaseOfCode;
    ULONG       BaseOfData;
    ULONG       ImageBase;
    ULONG       SectionAlignment;
    ULONG       FileAlignment;
    USHORT      MajorOperatingSystemVersion;
    USHORT      MinorOperatingSystemVersion;
    USHORT      MajorImageVersion;
    USHORT      MinorImageVersion;
    USHORT      MajorSubsystemVersion;
    USHORT      MinorSubsystemVersion;
    ULONG       Win32VersionValue;
    ULONG       SizeOfImage;
    ULONG       SizeOfHeaders;
    ULONG       CheckSum;
    USHORT      Subsystem;
    USHORT      DllCharacteristics;
    ULONG       SizeOfStackReserve;
    ULONG       SizeOfStackCommit;
    ULONG       SizeOfHeapReserve;
    ULONG       SizeOfHeapCommit;
    ULONG       LoaderFlags;
    ULONG       NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
} IMAGE_OPTIONAL_HEADER32, * PIMAGE_OPTIONAL_HEADER32;

typedef struct _MY_IMAGE_NT_HEADERS {
    ULONG Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER32 OptionalHeader;
} MY_IMAGE_NT_HEADERS, * PMY_IMAGE_NT_HEADERS;

typedef struct _IMAGE_EXPORT_DIRECTORY {
    ULONG   Characteristics;
    ULONG   TimeDateStamp;
    USHORT  MajorVersion;
    USHORT  MinorVersion;
    ULONG   Name;
    ULONG   Base;
    ULONG   NumberOfFunctions;
    ULONG   NumberOfNames;
    ULONG   AddressOfFunctions;
    ULONG   AddressOfNames;
    ULONG   AddressOfNameOrdinals;
} IMAGE_EXPORT_DIRECTORY, * PIMAGE_EXPORT_DIRECTORY;

const WCHAR* CryptoDLLs[] = {
    L"advapi32.dll",
    L"bcrypt.dll",
    L"ncrypt.dll",
    L"crypt32.dll",
    L"rsaenh.dll",
    L"bcryptprimitives.dll"
};

const CHAR* CryptoAPIs[] = {
    "CryptGenRandom", "CryptEncrypt", "CryptDecrypt", "CryptImportKey", "CryptExportKey",
    "CryptAcquireContextA", "CryptAcquireContextW", "CryptGenKey", "CryptDestroyKey",
    "BCryptGenRandom", "BCryptEncrypt", "BCryptDecrypt", "BCryptImportKey", "BCryptExportKey",
    "BCryptOpenAlgorithmProvider", "BCryptGenerateSymmetricKey", "BCryptCloseAlgorithmProvider",
    "NCryptCreatePersistedKey", "NCryptEncrypt", "NCryptDecrypt", "NCryptOpenKey",
    "CryptEncryptMessage", "CryptDecryptMessage", "CertOpenStore", "CertCloseStore",
    NULL
};

BOOLEAN SafeReadMemory(PVOID Address, PVOID Buffer, SIZE_T Length)
{
    __try {
        RtlCopyMemory(Buffer, Address, Length);
        return TRUE;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

BOOLEAN IsCryptoDLL(PUNICODE_STRING FullImageName)
{
    if (!FullImageName || !FullImageName->Buffer)
        return FALSE;

    UNICODE_STRING lowerImageName;
    WCHAR lowerBuffer[512] = { 0 };

    lowerImageName.Buffer = lowerBuffer;
    lowerImageName.Length = 0;
    lowerImageName.MaximumLength = sizeof(lowerBuffer);

    RtlDowncaseUnicodeString(&lowerImageName, FullImageName, FALSE);

    for (int i = 0; i < sizeof(CryptoDLLs) / sizeof(CryptoDLLs[0]); i++) {
        if (wcsstr(lowerImageName.Buffer, CryptoDLLs[i]) != NULL)
            return TRUE;
    }

    return FALSE;
}

VOID ParseExportTable(PVOID ImageBase, PUNICODE_STRING DllName, SIZE_T ImageSize)
{
    UNREFERENCED_PARAMETER(DllName);

    IMAGE_DOS_HEADER DosHeader = { 0 };
    MY_IMAGE_NT_HEADERS NtHeaders = { 0 };
    IMAGE_EXPORT_DIRECTORY ExportDir = { 0 };

    if (!SafeReadMemory(ImageBase, &DosHeader, sizeof(DosHeader)))
        return;

    if (DosHeader.e_magic != IMAGE_DOS_SIGNATURE)
        return;

    if (DosHeader.e_lfanew < sizeof(IMAGE_DOS_HEADER) || DosHeader.e_lfanew >= (LONG)ImageSize)
        return;

    PVOID NtHeaderAddr = (PUCHAR)ImageBase + DosHeader.e_lfanew;
    if (!SafeReadMemory(NtHeaderAddr, &NtHeaders, sizeof(NtHeaders)))
        return;

    if (NtHeaders.Signature != IMAGE_NT_SIGNATURE)
        return;

    ULONG exportDirRVA = 0;
    if (NtHeaders.OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT)
        exportDirRVA = NtHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;

    if (exportDirRVA == 0 || exportDirRVA >= (ULONG)ImageSize)
        return;

    PVOID ExportDirAddr = (PUCHAR)ImageBase + exportDirRVA;
    if (!SafeReadMemory(ExportDirAddr, &ExportDir, sizeof(ExportDir)))
        return;

    if (ExportDir.NumberOfNames == 0 || ExportDir.NumberOfNames > 65536)
        return;

    BOOLEAN foundCryptoAPI = FALSE;
    SIZE_T NamesBufferSize = ExportDir.NumberOfNames * sizeof(ULONG);
    SIZE_T OrdinalsBufferSize = ExportDir.NumberOfNames * sizeof(USHORT);
    SIZE_T FunctionsBufferSize = ExportDir.NumberOfFunctions * sizeof(ULONG);

    if (NamesBufferSize > 1024 * 1024 || OrdinalsBufferSize > 1024 * 1024 || FunctionsBufferSize > 1024 * 1024)
        return;

    PULONG pAddressOfNames = (PULONG)ExAllocatePool2(POOL_FLAG_NON_PAGED, NamesBufferSize, 'CRYP');
    PUSHORT pAddressOfNameOrdinals = (PUSHORT)ExAllocatePool2(POOL_FLAG_NON_PAGED, OrdinalsBufferSize, 'CRYP');
    PULONG pAddressOfFunctions = (PULONG)ExAllocatePool2(POOL_FLAG_NON_PAGED, FunctionsBufferSize, 'CRYP');

    if (!pAddressOfNames || !pAddressOfNameOrdinals || !pAddressOfFunctions)
        goto cleanup;

    if (!SafeReadMemory((PUCHAR)ImageBase + ExportDir.AddressOfNames, pAddressOfNames, NamesBufferSize) ||
        !SafeReadMemory((PUCHAR)ImageBase + ExportDir.AddressOfNameOrdinals, pAddressOfNameOrdinals, OrdinalsBufferSize) ||
        !SafeReadMemory((PUCHAR)ImageBase + ExportDir.AddressOfFunctions, pAddressOfFunctions, FunctionsBufferSize))
        goto cleanup;

    for (ULONG i = 0; i < ExportDir.NumberOfNames; i++) {
        CHAR FunctionName[256] = { 0 };
        if (!SafeReadMemory((PUCHAR)ImageBase + pAddressOfNames[i], FunctionName, sizeof(FunctionName) - 1))
            continue;

        for (int j = 0; CryptoAPIs[j] != NULL; j++) {
            if (strcmp(FunctionName, CryptoAPIs[j]) == 0) {
                if (!foundCryptoAPI) {
                    DbgPrint("    [*] Crypto APIs Available:\n");
                    foundCryptoAPI = TRUE;
                }
                USHORT ord = pAddressOfNameOrdinals[i];
                if (ord < ExportDir.NumberOfFunctions) {
                    ULONG funcRVA = pAddressOfFunctions[ord];
                    DbgPrint("        [+] %s @ RVA 0x%X\n", FunctionName, funcRVA);
                }
                break;
            }
        }
    }

    if (!foundCryptoAPI)
        DbgPrint("    [*] No common crypto APIs found in export table.\n");

cleanup:
    if (pAddressOfNames) ExFreePool(pAddressOfNames);
    if (pAddressOfNameOrdinals) ExFreePool(pAddressOfNameOrdinals);
    if (pAddressOfFunctions) ExFreePool(pAddressOfFunctions);
}

// ====================== 전체 경로 획득 함수 ======================
NTSTATUS GetProcessFullPath(HANDLE ProcessId, PUNICODE_STRING ImageFileName, PWCHAR OutputBuffer, SIZE_T BufferSize)
{
    PEPROCESS Process = NULL;
    NTSTATUS status = STATUS_SUCCESS;

    // 첫 번째 시도: ImageFileName 직접 사용
    if (ImageFileName && ImageFileName->Buffer && ImageFileName->Length > 0) {
        SIZE_T copyLength = min(ImageFileName->Length, BufferSize - sizeof(WCHAR));
        RtlCopyMemory(OutputBuffer, ImageFileName->Buffer, copyLength);
        OutputBuffer[copyLength / sizeof(WCHAR)] = L'\0';
        return STATUS_SUCCESS;
    }

    // 두 번째 시도: PEB에서 ImagePathName 읽기
    status = PsLookupProcessByProcessId(ProcessId, &Process);
    if (!NT_SUCCESS(status))
        return status;

    __try {
        // PEPROCESS는 불투명한 구조체이므로, 직접 PEB에 접근할 수 없음
        // Windows 10+ 에서는 PsGetProcessPeb가 내보내지 않음
        // 대신 Process 구조체의 특정 오프셋을 사용

        // EPROCESS 구조체에서 PEB는 보통 0x550 오프셋 (x64)
        // 하지만 WinVer에 따라 다르므로, 더 안정적인 방법을 사용

        // 방법 1: SeLocateProcessImageName 함수 재사용 (이미 사용 중)
        // 이미 LoadImageCallback에서 SeLocateProcessImageName으로 경로를 얻고 있으므로
        // 그 함수를 사용하는 것이 더 안정적

        PUNICODE_STRING ProcessImageNameFromSe = NULL;
        status = SeLocateProcessImageName(Process, &ProcessImageNameFromSe);

        if (NT_SUCCESS(status) && ProcessImageNameFromSe && ProcessImageNameFromSe->Buffer) {
            SIZE_T copyLength = min(ProcessImageNameFromSe->Length, BufferSize - sizeof(WCHAR));
            if (SafeReadMemory(ProcessImageNameFromSe->Buffer, OutputBuffer, copyLength)) {
                OutputBuffer[copyLength / sizeof(WCHAR)] = L'\0';
                ObDereferenceObject(Process);
                return STATUS_SUCCESS;
            }
        }

        // 방법 2: 직접 EPROCESS 오프셋 접근 (선택적 - 더 복잡함)
        // Windows 10/11 x64에서 PEB 오프셋은 약 0x550
        // 하지만 버전에 따라 다를 수 있으므로 주의 필요
#ifdef _WIN64
        const SIZE_T PEB_OFFSET = 0x550;  // Windows 10/11 x64 기준
#else
        const SIZE_T PEB_OFFSET = 0x1F0;  // Windows 10/11 x86 기준
#endif

        PPEB Peb = NULL;

        // EPROCESS에서 PEB 포인터 읽기
        if (!SafeReadMemory((PUCHAR)Process + PEB_OFFSET, &Peb, sizeof(PPEB))) {
            ObDereferenceObject(Process);
            return STATUS_INVALID_PARAMETER;
        }

        if (Peb == NULL) {
            ObDereferenceObject(Process);
            return STATUS_INVALID_PARAMETER;
        }

        // ProcessParameters 포인터 읽기
        PRTL_USER_PROCESS_PARAMETERS ProcessParameters = NULL;
        if (!SafeReadMemory(&Peb->ProcessParameters, &ProcessParameters, sizeof(PRTL_USER_PROCESS_PARAMETERS))) {
            ObDereferenceObject(Process);
            return STATUS_INVALID_PARAMETER;
        }

        if (ProcessParameters == NULL) {
            ObDereferenceObject(Process);
            return STATUS_INVALID_PARAMETER;
        }

        // ImagePathName 읽기
        UNICODE_STRING_CUSTOM ImagePath = { 0 };
        if (!SafeReadMemory(&ProcessParameters->ImagePathName, &ImagePath, sizeof(UNICODE_STRING_CUSTOM))) {
            ObDereferenceObject(Process);
            return STATUS_INVALID_PARAMETER;
        }

        if (ImagePath.Buffer == NULL || ImagePath.Length == 0) {
            ObDereferenceObject(Process);
            return STATUS_INVALID_PARAMETER;
        }

        // 이미지 경로 복사
        SIZE_T copyLength = min(ImagePath.Length, BufferSize - sizeof(WCHAR));
        if (!SafeReadMemory(ImagePath.Buffer, OutputBuffer, copyLength)) {
            ObDereferenceObject(Process);
            return STATUS_INVALID_PARAMETER;
        }

        OutputBuffer[copyLength / sizeof(WCHAR)] = L'\0';
        status = STATUS_SUCCESS;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        status = STATUS_INVALID_PARAMETER;
    }

    if (Process)
        ObDereferenceObject(Process);

    return status;
}


// ====================== SHA256 해시 계산 함수 ======================

/*
NTSTATUS CalculateFileSHA256(PUNICODE_STRING FilePath, PUCHAR pbHash, ULONG cbHash)
{
    NTSTATUS status = STATUS_SUCCESS;
    HANDLE hFile = NULL;
    IO_STATUS_BLOCK ioStatus = { 0 };
    OBJECT_ATTRIBUTES objAttr = { 0 };
    FILE_STANDARD_INFORMATION fileInfo = { 0 };
    BCRYPT_ALG_HANDLE hAlgorithm = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    PUCHAR pbFileBuffer = NULL;
    LARGE_INTEGER byteOffset = { 0 };

    if (!FilePath || !FilePath->Buffer || !pbHash || cbHash < SHA256_HASH_SIZE)
        return STATUS_INVALID_PARAMETER;

    // 1. 파일 열기
    InitializeObjectAttributes(&objAttr, FilePath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL, NULL);

    status = ZwOpenFile(&hFile, GENERIC_READ, &objAttr, &ioStatus,
        FILE_SHARE_READ, FILE_NON_DIRECTORY_FILE);
    if (!NT_SUCCESS(status))
    {
        DbgPrint("[!] ZwOpenFile failed: 0x%X\n", status);
        return status;
    }

    // 2. 파일 크기 확인
    status = ZwQueryInformationFile(hFile, &ioStatus, &fileInfo,
        sizeof(fileInfo),
        FileStandardInformation);
    if (!NT_SUCCESS(status))
    {
        DbgPrint("[!] ZwQueryInformationFile failed: 0x%X\n", status);
        ZwClose(hFile);
        return status;
    }

    // 파일이 너무 크면 실패
    if (fileInfo.EndOfFile.QuadPart > 500 * 1024 * 1024) // 500MB 제한
    {
        DbgPrint("[!] File too large for hashing\n");
        ZwClose(hFile);
        return STATUS_FILE_TOO_LARGE;
    }

    // 3. 파일 데이터 읽기용 버퍼 할당
    pbFileBuffer = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED,
        fileInfo.EndOfFile.LowPart,
        'HASH');
    if (!pbFileBuffer)
    {
        DbgPrint("[!] Memory allocation failed\n");
        ZwClose(hFile);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // 4. 파일 읽기
    status = ZwReadFile(hFile, NULL, NULL, NULL, &ioStatus,
        pbFileBuffer, fileInfo.EndOfFile.LowPart,
        &byteOffset, NULL);
    if (!NT_SUCCESS(status))
    {
        DbgPrint("[!] ZwReadFile failed: 0x%X\n", status);
        ExFreePool(pbFileBuffer);
        ZwClose(hFile);
        return status;
    }

    // 5. BCrypt 알고리즘 프로바이더 열기
    status = BCryptOpenAlgorithmProvider(&hAlgorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL, 0);
    if (!NT_SUCCESS(status))
    {
        DbgPrint("[!] BCryptOpenAlgorithmProvider failed: 0x%X\n", status);
        ExFreePool(pbFileBuffer);
        ZwClose(hFile);
        return status;
    }

    // 6. 해시 객체 생성
    status = BCryptCreateHash(hAlgorithm, &hHash, NULL, 0, NULL, 0, 0);
    if (!NT_SUCCESS(status))
    {
        DbgPrint("[!] BCryptCreateHash failed: 0x%X\n", status);
        BCryptCloseAlgorithmProvider(hAlgorithm, 0);
        ExFreePool(pbFileBuffer);
        ZwClose(hFile);
        return status;
    }

    // 7. 파일 데이터 해싱
    status = BCryptHashData(hHash, pbFileBuffer,
        fileInfo.EndOfFile.LowPart, 0);
    if (!NT_SUCCESS(status))
    {
        DbgPrint("[!] BCryptHashData failed: 0x%X\n", status);
        BCryptDestroyHash(hHash);
        BCryptCloseAlgorithmProvider(hAlgorithm, 0);
        ExFreePool(pbFileBuffer);
        ZwClose(hFile);
        return status;
    }

    // 8. 최종 해시값 획득
    status = BCryptFinishHash(hHash, pbHash, cbHash, 0);
    if (!NT_SUCCESS(status))
    {
        DbgPrint("[!] BCryptFinishHash failed: 0x%X\n", status);
    }
    else
    {
        DbgPrint("[+] File hash calculated successfully\n");
        // 해시 출력 (디버그용)
        for (ULONG i = 0; i < cbHash; i++)
            DbgPrint("%02X", pbHash[i]);
        DbgPrint("\n");
    }

    // 정리
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlgorithm, 0);
    ExFreePool(pbFileBuffer);
    ZwClose(hFile);

    return status;
}
*/

// ====================== 청크 단위 해시 계산 (대용량 파일용) ======================

/*
#define BUFFER_SIZE (64 * 1024) // 64KB 청크

NTSTATUS CalculateFileSHA256Chunked(PUNICODE_STRING FilePath, PUCHAR pbHash, ULONG cbHash)
{
    NTSTATUS status = STATUS_SUCCESS;
    HANDLE hFile = NULL;
    IO_STATUS_BLOCK ioStatus = { 0 };
    OBJECT_ATTRIBUTES objAttr = { 0 };
    FILE_STANDARD_INFORMATION fileInfo = { 0 };
    BCRYPT_ALG_HANDLE hAlgorithm = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    PUCHAR pbBuffer = NULL;
    LARGE_INTEGER byteOffset = { 0 };

    if (!FilePath || !FilePath->Buffer || !pbHash || cbHash < SHA256_HASH_SIZE)
        return STATUS_INVALID_PARAMETER;

    // 1. 파일 열기
    InitializeObjectAttributes(&objAttr, FilePath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL, NULL);

    status = ZwOpenFile(&hFile, GENERIC_READ, &objAttr, &ioStatus,
        FILE_SHARE_READ, FILE_NON_DIRECTORY_FILE);
    if (!NT_SUCCESS(status))
        return status;

    // 2. 파일 크기 확인
    status = ZwQueryInformationFile(hFile, &ioStatus, &fileInfo,
        sizeof(fileInfo),
        FileStandardInformation);
    if (!NT_SUCCESS(status))
    {
        ZwClose(hFile);
        return status;
    }

    // 3. 버퍼 할당
    pbBuffer = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, BUFFER_SIZE, 'HASH');
    if (!pbBuffer)
    {
        ZwClose(hFile);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // 4. BCrypt 설정
    status = BCryptOpenAlgorithmProvider(&hAlgorithm,
        BCRYPT_SHA256_ALGORITHM,
        NULL, 0);
    if (!NT_SUCCESS(status))
    {
        ExFreePool(pbBuffer);
        ZwClose(hFile);
        return status;
    }

    status = BCryptCreateHash(hAlgorithm, &hHash, NULL, 0, NULL, 0, 0);
    if (!NT_SUCCESS(status))
    {
        BCryptCloseAlgorithmProvider(hAlgorithm, 0);
        ExFreePool(pbBuffer);
        ZwClose(hFile);
        return status;
    }

    // 5. 청크 단위로 읽고 해싱
    byteOffset.QuadPart = 0;
    while (byteOffset.QuadPart < fileInfo.EndOfFile.QuadPart)
    {
        ULONG readSize = BUFFER_SIZE;
        if (fileInfo.EndOfFile.QuadPart - byteOffset.QuadPart < BUFFER_SIZE)
            readSize = (ULONG)(fileInfo.EndOfFile.QuadPart - byteOffset.QuadPart);

        status = ZwReadFile(hFile, NULL, NULL, NULL, &ioStatus,
            pbBuffer, readSize, &byteOffset, NULL);

        if (!NT_SUCCESS(status))
            break;

        // 해시 업데이트
        status = BCryptHashData(hHash, pbBuffer, readSize, 0);
        if (!NT_SUCCESS(status))
            break;

        byteOffset.QuadPart += readSize;
    }

    // 6. 최종 해시값 획득
    if (NT_SUCCESS(status))
    {
        status = BCryptFinishHash(hHash, pbHash, cbHash, 0);
    }

    // 정리
    BCryptDestroyHash(hHash);
    BCryptCloseAlgorithmProvider(hAlgorithm, 0);
    ExFreePool(pbBuffer);
    ZwClose(hFile);

    return status;
}

*/

// ====================== IOCTL 통신 부분 ======================
NTSTATUS DispatchCreate(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}
NTSTATUS DispatchClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}
NTSTATUS DispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_SUCCESS;
    ULONG_PTR information = 0;

    ExAcquireFastMutex(&g_NotificationMutex);

    if (stack->Parameters.DeviceIoControl.IoControlCode == IOCTL_GET_CRYPTO_NOTIFICATION) {
        // 출력 버퍼 크기 체크 (중요! sizeof(CRYPTO_NOTIFICATION)만 체크)
        if (stack->Parameters.DeviceIoControl.OutputBufferLength < sizeof(CRYPTO_NOTIFICATION)) {
            status = STATUS_BUFFER_TOO_SMALL;
        }
        else if (IsListEmpty(&g_NotificationList)) {
            // 리스트가 비어있으면 IRP를 pending
            if (g_PendingIrp == NULL) {
                IoMarkIrpPending(Irp);
                g_PendingIrp = Irp;
                ExReleaseFastMutex(&g_NotificationMutex);
                return STATUS_PENDING;
            }
            else {
                status = STATUS_DEVICE_BUSY;
            }
        }
        else {
            // 리스트에서 데이터 꺼내기 (INTERNAL 구조체 사용)
            PLIST_ENTRY entry = RemoveHeadList(&g_NotificationList);
            PCRYPTO_NOTIFICATION_INTERNAL notifInternal = CONTAINING_RECORD(entry, CRYPTO_NOTIFICATION_INTERNAL, ListEntry);

            // 유저모드로는 Data 부분만 전송
            RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, &notifInternal->Data, sizeof(CRYPTO_NOTIFICATION));
            information = sizeof(CRYPTO_NOTIFICATION);

            ExFreePool(notifInternal);
        }
    }
    else {
        status = STATUS_INVALID_DEVICE_REQUEST;
    }

    ExReleaseFastMutex(&g_NotificationMutex);

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}


// ====================== 이미지 로드 콜백 + 알림 전송 ======================
VOID LoadImageCallback(PUNICODE_STRING FullImageName, HANDLE ProcessId, PIMAGE_INFO ImageInfo)
{
    if (ImageInfo->SystemModeImage || ProcessId == 0)
        return;

    if (!FullImageName || !FullImageName->Buffer)
        return;

    if (IsCryptoDLL(FullImageName)) {
        PEPROCESS Process = NULL;
        PUNICODE_STRING ProcessImageName = NULL;

        DbgPrint("\n[CRYPTO] ========================================\n");

        if (NT_SUCCESS(PsLookupProcessByProcessId(ProcessId, &Process))) {
            if (NT_SUCCESS(SeLocateProcessImageName(Process, &ProcessImageName))) {
                DbgPrint("[CRYPTO] PROCESS: %wZ (PID: %lu)\n", ProcessImageName, (ULONG)(ULONG_PTR)ProcessId);

                DbgPrint("[CRYPTO] LOADED DLL: %wZ\n", FullImageName);
                DbgPrint("[CRYPTO] Base Address: 0x%p, Size: %llu bytes\n", ImageInfo->ImageBase, ImageInfo->ImageSize);

                // Export table 파싱 (기존 동작)
                ParseExportTable(ImageInfo->ImageBase, FullImageName, (SIZE_T)ImageInfo->ImageSize);

                /*
                // === 파일 해시 계산 ===
                UCHAR fileHash[SHA256_HASH_SIZE] = { 0 };
                NTSTATUS hashStatus;

                // 작은 파일은 전체 로드, 큰 파일은 청크 단위
                if (ImageInfo->ImageSize < 100 * 1024 * 1024) // 100MB 이하
                {
                    hashStatus = CalculateFileSHA256(ProcessImageName, fileHash, SHA256_HASH_SIZE);
                }
                else
                {
                    hashStatus = CalculateFileSHA256Chunked(ProcessImageName, fileHash, SHA256_HASH_SIZE);
                }

                */

                // === 알림 구조체 생성 ===
                PCRYPTO_NOTIFICATION_INTERNAL notif = (PCRYPTO_NOTIFICATION_INTERNAL)ExAllocatePool2(
                    POOL_FLAG_NON_PAGED,
                    sizeof(CRYPTO_NOTIFICATION_INTERNAL),
                    'CRYP');

                if (notif) {
                    // 구조체 완전히 0으로 초기화
                    RtlZeroMemory(notif, sizeof(CRYPTO_NOTIFICATION_INTERNAL));

                    // 데이터 채우기
                    notif->Data.ProcessId = HandleToULong(ProcessId);

                    wcsncpy_s(notif->Data.DllName, 128, FullImageName->Buffer, min(FullImageName->Length / sizeof(WCHAR), 127));
                    notif->Data.DllName[127] = L'\0';

                    wcsncpy_s(notif->Data.ProcessName, 128, ProcessImageName->Buffer, min(ProcessImageName->Length / sizeof(WCHAR), 127));
                    notif->Data.ProcessName[127] = L'\0';

                    wcsncpy_s(notif->Data.ExecutablePath, 256, ProcessImageName->Buffer, min(ProcessImageName->Length / sizeof(WCHAR), 255));
                    notif->Data.ExecutablePath[255] = L'\0';

                    /*
                    // === 해시값 복사 ===
                    if (NT_SUCCESS(hashStatus))
                    {
                        RtlCopyMemory(notif->Data.FileHash, fileHash, SHA256_HASH_SIZE);
                        DbgPrint("[+] File hash: ");
                        for (ULONG i = 0; i < SHA256_HASH_SIZE; i++)
                            DbgPrint("%02X", fileHash[i]);
                        DbgPrint("\n");
                    }
                    else
                    {
                        DbgPrint("[!] Hash calculation failed: 0x%X\n", hashStatus);
                        RtlZeroMemory(notif->Data.FileHash, SHA256_HASH_SIZE);
                    }
                    */

                    // === IRP 또는 큐에 전송 ===
                    ExAcquireFastMutex(&g_NotificationMutex);

                    if (g_PendingIrp != NULL) {
                        // Pending IRP가 있으면 즉시 완료
                        PIRP irp = g_PendingIrp;
                        g_PendingIrp = NULL;

                        PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);

                        if (stack->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(CRYPTO_NOTIFICATION)) {
                            RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, &notif->Data, sizeof(CRYPTO_NOTIFICATION));
                            irp->IoStatus.Information = sizeof(CRYPTO_NOTIFICATION);
                            irp->IoStatus.Status = STATUS_SUCCESS;
                        }

                        ExFreePool(notif);
                        ExReleaseFastMutex(&g_NotificationMutex);
                        IoCompleteRequest(irp, IO_NO_INCREMENT);
                    }
                    else {
                        // Pending IRP가 없으면 큐에 저장
                        InsertTailList(&g_NotificationList, &notif->ListEntry);
                        ExReleaseFastMutex(&g_NotificationMutex);
                    }
                }

                ExFreePool(ProcessImageName);
            }
            else {
                DbgPrint("[CRYPTO] PROCESS: (Unknown) PID: %lu\n", (ULONG)(ULONG_PTR)ProcessId);
                DbgPrint("[CRYPTO] DLL: %wZ\n", FullImageName);
            }

            ObDereferenceObject(Process);
        }

        DbgPrint("[CRYPTO] ========================================\n\n");
    }
}


// ====================== 언로드 및 엔트리 ======================
VOID DriverUnload(PDRIVER_OBJECT DriverObject) {
    UNREFERENCED_PARAMETER(DriverObject);
    IoDeleteSymbolicLink(&g_SymbolicLinkName);
    IoDeleteDevice(g_DeviceObject);
    PsRemoveLoadImageNotifyRoutine(LoadImageCallback);
    DbgPrint("[CRYPTO] Driver unloaded.\n");
}
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);
    RtlInitUnicodeString(&g_SymbolicLinkName, L"\\DosDevices\\mzmz");
    UNICODE_STRING deviceName; RtlInitUnicodeString(&deviceName, L"\\Device\\mzmz");
    NTSTATUS status;
    status = IoCreateDevice(DriverObject, 0, &deviceName, FILE_DEVICE_UNKNOWN, 0, FALSE, &g_DeviceObject);
    if (!NT_SUCCESS(status)) return status;
    status = IoCreateSymbolicLink(&g_SymbolicLinkName, &deviceName);
    if (!NT_SUCCESS(status)) { IoDeleteDevice(g_DeviceObject); return status; }

    DriverObject->DriverUnload = DriverUnload;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = DispatchCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DispatchClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchDeviceControl;

    ExInitializeFastMutex(&g_NotificationMutex);
    InitializeListHead(&g_NotificationList);

    status = PsSetLoadImageNotifyRoutine(LoadImageCallback);
    DbgPrint("[CRYPTO] ========================================\n");
    DbgPrint("[CRYPTO] Crypto DLL Monitor Driver Loading...\n");
    if (!NT_SUCCESS(status)) {
        DbgPrint("[CRYPTO] ERROR: Failed to register callback (0x%X)\n", status);
        return status;
    }
    DbgPrint("[CRYPTO] Driver loaded successfully!\n");
    DbgPrint("[CRYPTO] Monitoring: advapi32, bcrypt, ncrypt, crypt32, rsaenh, bcryptprimitives\n");
    DbgPrint("[CRYPTO] ========================================\n\n");

    return STATUS_SUCCESS;
}