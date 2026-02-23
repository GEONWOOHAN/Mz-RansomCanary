#pragma once

/*
 * CryptoNotify.h  IOCTL code and CRYPTO_NOTIFICATION record shared between
 * the kernel driver and the monitor.
 */

#ifndef _KERNEL_MODE
/* User-mode: pull in Windows base types via windows.h */
#ifndef _WINDOWS_
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif
#else
/* Kernel-mode: ntdef.h provides ULONG, WCHAR, etc. without conflicts.
 * It is safe to include here because it uses include guards (_NTDEF_). */
#include <ntdef.h>
#endif

#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access)                         \
  (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#define FILE_DEVICE_UNKNOWN 0x00000022
#define METHOD_BUFFERED 0
#define FILE_ANY_ACCESS 0
#endif

#define IOCTL_GET_CRYPTO_NOTIFICATION                                          \
  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _CRYPTO_NOTIFICATION {
  ULONG ProcessId;
  WCHAR DllName[128];
  WCHAR ProcessName[128];
  WCHAR ExecutablePath[256];
} CRYPTO_NOTIFICATION, *PCRYPTO_NOTIFICATION;

#ifdef _KERNEL_MODE
typedef struct _CRYPTO_NOTIFICATION_INTERNAL {
  LIST_ENTRY ListEntry;
  CRYPTO_NOTIFICATION Data;
} CRYPTO_NOTIFICATION_INTERNAL, *PCRYPTO_NOTIFICATION_INTERNAL;
#endif
