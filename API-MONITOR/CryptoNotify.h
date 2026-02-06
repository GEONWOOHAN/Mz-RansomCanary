#pragma once

#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) ( \
    ((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method) \
)
#define FILE_DEVICE_UNKNOWN             0x00000022
#define METHOD_BUFFERED                 0
#define FILE_ANY_ACCESS                 0
#endif

#define IOCTL_GET_CRYPTO_NOTIFICATION CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

// ===== 해시값 크기 =====
#define SHA256_HASH_SIZE 32

// ===== 알림 구조체 (서명 정보 + 해시값 포함) =====
typedef struct _CRYPTO_NOTIFICATION {
    ULONG ProcessId;
    WCHAR DllName[128];
    WCHAR ProcessName[128];
    WCHAR ExecutablePath[256];
    //UCHAR FileHash[SHA256_HASH_SIZE];  // SHA256 해시값 (32바이트)
} CRYPTO_NOTIFICATION, * PCRYPTO_NOTIFICATION;

#ifdef _KERNEL_MODE
typedef struct _CRYPTO_NOTIFICATION_INTERNAL {
    LIST_ENTRY ListEntry;
    CRYPTO_NOTIFICATION Data;
} CRYPTO_NOTIFICATION_INTERNAL, * PCRYPTO_NOTIFICATION_INTERNAL;
#endif