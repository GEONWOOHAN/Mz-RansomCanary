#pragma once

/*
 * CryptoNotify.h — Kernel-usermode IPC protocol for cryptographic DLL load events.
 * Included by the minifilter driver (_KERNEL_MODE) and the monitor process.
 */

#ifndef CTL_CODE
#define CTL_CODE(DeviceType,Function,Method,Access) \
    (((DeviceType)<<16)|((Access)<<14)|((Function)<<2)|(Method))
#define FILE_DEVICE_UNKNOWN 0x00000022
#define METHOD_BUFFERED     0
#define FILE_ANY_ACCESS     0
#endif

#define IOCTL_GET_CRYPTO_NOTIFICATION \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _CRYPTO_NOTIFICATION {
    ULONG ProcessId;
    WCHAR DllName[128];
    WCHAR ProcessName[128];
    WCHAR ExecutablePath[256];
} CRYPTO_NOTIFICATION, *PCRYPTO_NOTIFICATION;

#ifdef _KERNEL_MODE
typedef struct _CRYPTO_NOTIFICATION_INTERNAL {
    LIST_ENTRY          ListEntry;
    CRYPTO_NOTIFICATION Data;
} CRYPTO_NOTIFICATION_INTERNAL, *PCRYPTO_NOTIFICATION_INTERNAL;
#endif
