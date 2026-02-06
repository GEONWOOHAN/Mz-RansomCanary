#pragma once

#ifdef KERNEL_MODE
#include <fltKernel.h>
#else
#include <Windows.h>
#endif

#define SHARED_MEMORY_SIZE 32768  // 32KB (충분한 크기)
#define SHARED_SECTION_NAME L"\\BaseNamedObjects\\CanaryMonitorSharedMem"

// 큐 크기: 32개 슬롯 (sizeof(CANARY_EVENT)=~412 bytes, 32*412=13,184 < 32,768)
#define CANARY_QUEUE_SIZE 32

// 개별 이벤트 구조체
typedef struct _CANARY_EVENT
{
    ULONG SuspendedPid;              // 의심 프로세스 PID
    WCHAR ProcessName[64];           // 프로세스 이름
    WCHAR CanaryFilePath[128];       // 카나리 파일 경로
    LARGE_INTEGER DetectionTime;     // 탐지 시각
    ULONG IrpType;                   // IRP 타입
    ULONG FileInformationClass;      // SET_INFORMATION 전용
    ULONG NeedsResume;               // 덤프 후 재개 여부
    ULONG SequenceNumber;            // 순서 보장용 시퀀스

} CANARY_EVENT, *PCANARY_EVENT;

// 순환 큐 기반 공유 메모리 구조체
typedef struct _CANARY_SHARED_QUEUE
{
    // 동기화 플래그
    volatile LONG WritePos;          // 커널이 쓸 다음 위치
    volatile LONG ReadPos;           // 유저모드가 읽을 다음 위치
    volatile LONG EventFlag;         // 이벤트 시그널

    // 통계
    ULONG TotalDetections;           // 전체 탐지 횟수
    ULONG OverflowCount;             // 큐 오버플로우 횟수
    ULONG LastError;                 // 마지막 오류

    // 순환 큐 배열
    CANARY_EVENT Events[CANARY_QUEUE_SIZE];

} CANARY_SHARED_QUEUE, *PCANARY_SHARED_QUEUE;

// 하위 호환성 별칭
typedef CANARY_SHARED_QUEUE CANARY_SHARED_DATA;
typedef PCANARY_SHARED_QUEUE PCANARY_SHARED_DATA;
