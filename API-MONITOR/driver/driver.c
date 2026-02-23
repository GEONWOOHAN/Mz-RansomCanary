/* driver.c  Kernel driver: detects cryptographic DLL loads via
 * PsSetLoadImageNotifyRoutine and delivers events over IOCTL. */

#include "../shared/CryptoNotify.h"
#include <ntifs.h>
#include <ntstrsafe.h>

/* ── Globals ── */

static LIST_ENTRY g_List;
static FAST_MUTEX g_Mutex;
static PIRP g_PendingIrp = NULL;
static PDEVICE_OBJECT g_Device = NULL;
static UNICODE_STRING g_Symlink;

/* PE/PEB partial type mirrors — avoids pulling in full ntifs PEB headers. */

typedef struct {
  USHORT Length, MaximumLength;
  PWSTR Buffer;
} USTR;

typedef struct {
  ULONG MaxLen, Len, Flags, DbgFlags;
  PVOID ConHdl;
  ULONG ConFlg;
  PVOID StdIn, StdOut, StdErr;
  USTR CurDir;
  PVOID CurDirHdl;
  USTR DllPath, ImagePath, CmdLine;
} MY_PARAMS;

typedef struct {
  ULONG Len;
  BOOLEAN Init;
  PVOID Ss;
  LIST_ENTRY Load, Mem, Init2;
} MY_LDR;

typedef struct {
  BOOLEAN IAS, RIEO, BD, Spare;
  PVOID Mut, ImageBase;
  MY_LDR *Ldr;
  MY_PARAMS *Params;
} MY_PEB;

/* PE signature and export directory constants */
#define DOS_SIG 0x5A4D    /* IMAGE_DOS_HEADER.e_magic  */
#define NT_SIG 0x00004550 /* IMAGE_NT_HEADERS.Signature */
#define DIR_EXP 0         /* IMAGE_DIRECTORY_ENTRY_EXPORT */
#define NDIR 16           /* IMAGE_NUMBEROF_DIRECTORY_ENTRIES */

typedef struct {
  USHORT e_magic, e_cblp, e_cp, e_crlc, e_cparhdr;
  USHORT e_minalloc, e_maxalloc, e_ss, e_sp, e_csum, e_ip, e_cs, e_lfarlc,
      e_ovno;
  USHORT e_res[4], e_oemid, e_oeminfo, e_res2[10];
  LONG e_lfanew;
} MY_DOS;
typedef struct {
  ULONG VA, Size;
} MY_DD;
typedef struct {
  USHORT Mach, NSec;
  ULONG TDS, PtSym, NSym;
  USHORT SOpt, Char;
} MY_FH;
typedef struct {
  USHORT Magic;
  UCHAR MajLnk, MinLnk;
  ULONG SzCode, SzInit, SzUninit, EP, BaseCode, BaseData, ImageBase;
  ULONG SecAlign, FileAlign;
  USHORT MajOS, MinOS, MajImg, MinImg, MajSS, MinSS;
  ULONG W32Ver, SzImg, SzHdr, ChkSum;
  USHORT Sub, DllChar;
  ULONG SzStkRes, SzStkCmt, SzHpRes, SzHpCmt, LdrFlg, NDir;
  MY_DD DataDir[NDIR];
} MY_OH;
typedef struct {
  ULONG Sig;
  MY_FH Fh;
  MY_OH Oh;
} MY_NT;
typedef struct {
  ULONG Char, TDS;
  USHORT MajV, MinV;
  ULONG Name, Base, NFn, NNm;
  ULONG AoFn, AoNm, AoOrd;
} MY_EXP;

static const WCHAR *kDlls[] = {L"advapi32.dll", L"bcrypt.dll",
                               L"ncrypt.dll",   L"crypt32.dll",
                               L"rsaenh.dll",   L"bcryptprimitives.dll"};

static const CHAR *kAPIs[] = {"CryptGenRandom",
                              "CryptEncrypt",
                              "CryptDecrypt",
                              "CryptImportKey",
                              "CryptExportKey",
                              "CryptAcquireContextA",
                              "CryptAcquireContextW",
                              "CryptGenKey",
                              "CryptDestroyKey",
                              "BCryptGenRandom",
                              "BCryptEncrypt",
                              "BCryptDecrypt",
                              "BCryptImportKey",
                              "BCryptExportKey",
                              "BCryptOpenAlgorithmProvider",
                              "BCryptGenerateSymmetricKey",
                              "BCryptCloseAlgorithmProvider",
                              "NCryptCreatePersistedKey",
                              "NCryptEncrypt",
                              "NCryptDecrypt",
                              "NCryptOpenKey",
                              "CryptEncryptMessage",
                              "CryptDecryptMessage",
                              "CertOpenStore",
                              "CertCloseStore",
                              NULL};

/* ── Utilities ── */

static BOOLEAN SafeRead(PVOID src, PVOID dst, SIZE_T n) {
  __try {
    RtlCopyMemory(dst, src, n);
    return TRUE;
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return FALSE;
  }
}

static BOOLEAN IsCryptoDll(PUNICODE_STRING name) {
  if (!name || !name->Buffer)
    return FALSE;
  WCHAR low[512] = {0};
  UNICODE_STRING ls = {0, sizeof(low), low};
  RtlDowncaseUnicodeString(&ls, name, FALSE);
  for (int i = 0; i < ARRAYSIZE(kDlls); i++)
    if (wcsstr(low, kDlls[i]))
      return TRUE;
  return FALSE;
}

/* Scan the PE export directory for known cryptographic API names. */
static VOID ParseExportTable(PVOID base, SIZE_T size) {
  MY_DOS dos = {0};
  MY_NT nt = {0};
  MY_EXP exp = {0};
  if (!SafeRead(base, &dos, sizeof(dos)) || dos.e_magic != DOS_SIG)
    return;
  if (dos.e_lfanew < (LONG)sizeof(dos) || dos.e_lfanew >= (LONG)size)
    return;
  if (!SafeRead((PUCHAR)base + dos.e_lfanew, &nt, sizeof(nt)) ||
      nt.Sig != NT_SIG)
    return;
  ULONG expRva = nt.Oh.NDir > DIR_EXP ? nt.Oh.DataDir[DIR_EXP].VA : 0;
  if (!expRva || expRva >= (ULONG)size)
    return;
  if (!SafeRead((PUCHAR)base + expRva, &exp, sizeof(exp)))
    return;
  if (!exp.NNm || exp.NNm > 65536)
    return;

  SIZE_T nsz = exp.NNm * 4, osz = exp.NNm * 2, fsz = exp.NFn * 4;
  if (nsz > 1 << 20 || osz > 1 << 20 || fsz > 1 << 20)
    return;
  PULONG pN = ExAllocatePool2(POOL_FLAG_NON_PAGED, nsz, 'CRYP');
  PUSHORT pO = ExAllocatePool2(POOL_FLAG_NON_PAGED, osz, 'CRYP');
  PULONG pF = ExAllocatePool2(POOL_FLAG_NON_PAGED, fsz, 'CRYP');
  if (!pN || !pO || !pF)
    goto done;
  if (!SafeRead((PUCHAR)base + exp.AoNm, pN, nsz) ||
      !SafeRead((PUCHAR)base + exp.AoOrd, pO, osz) ||
      !SafeRead((PUCHAR)base + exp.AoFn, pF, fsz))
    goto done;
  for (ULONG i = 0; i < exp.NNm; i++) {
    CHAR fn[256] = {0};
    if (!SafeRead((PUCHAR)base + pN[i], fn, 255))
      continue;
    for (int j = 0; kAPIs[j]; j++)
      if (!strcmp(fn, kAPIs[j])) {
        USHORT ord = pO[i];
        if (ord < exp.NFn)
          DbgPrint("  [+] %s @ RVA 0x%X\n", fn, pF[ord]);
        break;
      }
  }
done:
  if (pN)
    ExFreePool(pN);
  if (pO)
    ExFreePool(pO);
  if (pF)
    ExFreePool(pF);
}

/* ── IOCTL dispatch ── */

static NTSTATUS OnCreate(PDEVICE_OBJECT d, PIRP irp) {
  UNREFERENCED_PARAMETER(d);
  irp->IoStatus.Status = STATUS_SUCCESS;
  irp->IoStatus.Information = 0;
  IoCompleteRequest(irp, IO_NO_INCREMENT);
  return STATUS_SUCCESS;
}

static NTSTATUS OnIoctl(PDEVICE_OBJECT d, PIRP irp) {
  UNREFERENCED_PARAMETER(d);
  PIO_STACK_LOCATION stk = IoGetCurrentIrpStackLocation(irp);
  NTSTATUS st = STATUS_SUCCESS;
  ULONG_PTR info = 0;
  ExAcquireFastMutex(&g_Mutex);
  if (stk->Parameters.DeviceIoControl.IoControlCode !=
      IOCTL_GET_CRYPTO_NOTIFICATION) {
    st = STATUS_INVALID_DEVICE_REQUEST;
  } else if (stk->Parameters.DeviceIoControl.OutputBufferLength <
             sizeof(CRYPTO_NOTIFICATION)) {
    st = STATUS_BUFFER_TOO_SMALL;
  } else if (IsListEmpty(&g_List)) {
    if (!g_PendingIrp) {
      IoMarkIrpPending(irp);
      g_PendingIrp = irp;
      ExReleaseFastMutex(&g_Mutex);
      return STATUS_PENDING;
    }
    st = STATUS_DEVICE_BUSY;
  } else {
    PCRYPTO_NOTIFICATION_INTERNAL r = CONTAINING_RECORD(
        RemoveHeadList(&g_List), CRYPTO_NOTIFICATION_INTERNAL, ListEntry);
    RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, &r->Data,
                  sizeof(CRYPTO_NOTIFICATION));
    info = sizeof(CRYPTO_NOTIFICATION);
    ExFreePool(r);
  }
  ExReleaseFastMutex(&g_Mutex);
  irp->IoStatus.Status = st;
  irp->IoStatus.Information = info;
  IoCompleteRequest(irp, IO_NO_INCREMENT);
  return st;
}

/* ── Image load callback ── */

/* PsSetLoadImageNotifyRoutine callback: enqueues a CRYPTO_NOTIFICATION for
 * each cryptographic DLL load and completes any pending IOCTL IRP. */
VOID OnImageLoad(PUNICODE_STRING fullName, HANDLE pid, PIMAGE_INFO info) {
  if (info->SystemModeImage || !pid || !fullName || !fullName->Buffer)
    return;
  if (!IsCryptoDll(fullName))
    return;

  PEPROCESS proc = NULL;
  PUNICODE_STRING procName = NULL;
  if (!NT_SUCCESS(PsLookupProcessByProcessId(pid, &proc)))
    return;
  if (!NT_SUCCESS(SeLocateProcessImageName(proc, &procName))) {
    ObDereferenceObject(proc);
    return;
  }

  DbgPrint("[CRYPTO] PID=%lu DLL=%wZ\n", (ULONG)(ULONG_PTR)pid, fullName);
  ParseExportTable(info->ImageBase, (SIZE_T)info->ImageSize);

  PCRYPTO_NOTIFICATION_INTERNAL n = ExAllocatePool2(
      POOL_FLAG_NON_PAGED, sizeof(CRYPTO_NOTIFICATION_INTERNAL), 'CRYP');
  if (n) {
    RtlZeroMemory(n, sizeof(*n));
    n->Data.ProcessId = HandleToULong(pid);
    wcsncpy_s(n->Data.DllName, 128, fullName->Buffer,
              min(fullName->Length / 2, 127));
    wcsncpy_s(n->Data.ProcessName, 128, procName->Buffer,
              min(procName->Length / 2, 127));
    wcsncpy_s(n->Data.ExecutablePath, 256, procName->Buffer,
              min(procName->Length / 2, 255));

    ExAcquireFastMutex(&g_Mutex);
    if (g_PendingIrp) {
      PIRP irp = g_PendingIrp;
      g_PendingIrp = NULL;
      PIO_STACK_LOCATION stk = IoGetCurrentIrpStackLocation(irp);
      if (stk->Parameters.DeviceIoControl.OutputBufferLength >=
          sizeof(CRYPTO_NOTIFICATION)) {
        RtlCopyMemory(irp->AssociatedIrp.SystemBuffer, &n->Data,
                      sizeof(CRYPTO_NOTIFICATION));
        irp->IoStatus.Information = sizeof(CRYPTO_NOTIFICATION);
        irp->IoStatus.Status = STATUS_SUCCESS;
      }
      ExFreePool(n);
      ExReleaseFastMutex(&g_Mutex);
      IoCompleteRequest(irp, IO_NO_INCREMENT);
    } else {
      InsertTailList(&g_List, &n->ListEntry);
      ExReleaseFastMutex(&g_Mutex);
    }
  }
  ExFreePool(procName);
  ObDereferenceObject(proc);
}

/* ── DriverEntry / DriverUnload ── */

static VOID OnUnload(PDRIVER_OBJECT drv) {
  UNREFERENCED_PARAMETER(drv);
  PsRemoveLoadImageNotifyRoutine(OnImageLoad);
  IoDeleteSymbolicLink(&g_Symlink);
  IoDeleteDevice(g_Device);
  DbgPrint("[CRYPTO] Driver unloaded.\n");
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg) {
  UNREFERENCED_PARAMETER(reg);
  UNICODE_STRING dev;
  RtlInitUnicodeString(&dev, L"\\Device\\mzmz");
  RtlInitUnicodeString(&g_Symlink, L"\\DosDevices\\mzmz");

  NTSTATUS st =
      IoCreateDevice(drv, 0, &dev, FILE_DEVICE_UNKNOWN, 0, FALSE, &g_Device);
  if (!NT_SUCCESS(st))
    return st;
  st = IoCreateSymbolicLink(&g_Symlink, &dev);
  if (!NT_SUCCESS(st)) {
    IoDeleteDevice(g_Device);
    return st;
  }

  drv->DriverUnload = OnUnload;
  drv->MajorFunction[IRP_MJ_CREATE] = OnCreate;
  drv->MajorFunction[IRP_MJ_CLOSE] = OnCreate;
  drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = OnIoctl;

  ExInitializeFastMutex(&g_Mutex);
  InitializeListHead(&g_List);

  st = PsSetLoadImageNotifyRoutine(OnImageLoad);
  if (!NT_SUCCESS(st)) {
    IoDeleteSymbolicLink(&g_Symlink);
    IoDeleteDevice(g_Device);
    return st;
  }
  DbgPrint("[CRYPTO] Driver loaded. Monitoring crypto DLLs.\n");
  return STATUS_SUCCESS;
}
