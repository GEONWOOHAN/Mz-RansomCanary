# 카나리 드라이버 완벽 가이드

## 📋 목차
1. [개요](#개요)
2. [카나리 파일이란?](#카나리-파일이란)
3. [시스템 아키텍처](#시스템-아키텍처)
4. [초기화 과정](#초기화-과정)
5. [실시간 모니터링](#실시간-모니터링)
6. [탐지 및 대응 흐름](#탐지-및-대응-흐름)
7. [IRP 타입별 처리](#irp-타입별-처리)
8. [서명 검증 및 화이트리스트](#서명-검증-및-화이트리스트)
9. [메모리 덤프 생성](#메모리-덤프-생성)
10. [프로세스 재개 결정](#프로세스-재개-결정)

---

## 개요

**카나리 드라이버**는 랜섬웨어를 탐지하고 차단하기 위한 Windows 커널 모드 드라이버 시스템입니다. "카나리 파일"이라는 허니팟 파일을 사용하여 랜섬웨어의 파일 암호화 시도를 실시간으로 감지합니다.

### 핵심 개념
- **카나리 파일**: 랜섬웨어가 암호화하려고 시도할 때 탐지되는 허니팟 파일
- **즉시 프로세스 중지**: 의심스러운 프로세스를 즉시 일시 중지하여 암호화 진행 방지
- **메모리 덤프**: 암호화 키 복구를 위한 프로세스 메모리 전체 덤프 생성
- **선택적 재개**: 파일이 실제로 변경되지 않았다면 프로세스를 재개 (오탐 방지)

---

## 카나리 파일이란?

### 정의
카나리 파일은 랜섬웨어가 접근하거나 암호화하려고 시도할 때 탐지를 트리거하는 특수한 파일입니다. 실제 중요한 파일처럼 보이지만, 실제로는 모니터링용 허니팟입니다.

### 파일 패턴
```
*\MZCOMPANY.*
```
- 모든 드라이브의 모든 경로에서 `MZCOMPANY`라는 이름을 가진 파일을 모니터링
- 확장자는 자유롭게 설정 가능 (`.DOC`, `.JPG`, `.XLSX` 등)

### 파일 내용
- **초기 상태**: 모든 바이트가 `'A'` (0x41)로 채워져 있음
- **탐지 기준**: 파일 내용이 `'A'`가 아닌 다른 값으로 변경되면 랜섬웨어로 판단

### 카나리 파일 생성 예시
```cmd
# 1. 빈 파일 생성 (1000 바이트)
fsutil file createnew C:\test\MZCOMPANY.DOC 1000

# 2. 모든 바이트를 'A'로 채우기 (Python 사용)
python -c "with open(r'C:\test\MZCOMPANY.DOC', 'wb') as f: f.write(b'A' * 1000)"
```

---

## 시스템 아키텍처

카나리 드라이버는 **3개의 주요 컴포넌트**로 구성됩니다:

### 1. MiniFilter (커널 드라이버)
**위치**: `MiniFilter/MinifilterDriver.cpp`

**역할**:
- 파일 시스템의 모든 파일 접근을 실시간 모니터링
- 카나리 파일 패턴과 일치하는 파일 접근 감지
- 5가지 IRP(Input/Output Request Packet) 작업 모니터링:
  - `IRP_MJ_CREATE`: 파일 열기/생성
  - `IRP_MJ_READ`: 파일 읽기
  - `IRP_MJ_WRITE`: 파일 쓰기
  - `IRP_MJ_CLEANUP`: 파일 핸들 닫기 (메모리 맵 쓰기 포함)
  - `IRP_MJ_SET_INFORMATION`: 파일 삭제/이름 변경

**특징**:
- 커널 모드에서 실행 (최고 수준의 권한)
- 모든 파일 접근을 가로채서 검사
- DELETE/RENAME 작업은 즉시 차단 (`STATUS_ACCESS_DENIED`)

### 2. CanaryMonitor (사용자 모드 애플리케이션)
**위치**: `CanaryMonitor/CanaryMonitor.cpp`

**역할**:
- 드라이버 설치 및 로드
- 커널에서 전송된 이벤트 수신 및 처리
- 프로세스 일시 중지 (`NtSuspendProcess`)
- 파일 내용 검증 (`VerifyCanaryFile`)
- 메모리 덤프 생성 (`MiniDumpWriteDump`)
- 프로세스 재개 결정 (`NtResumeProcess`)

**특징**:
- 드라이버(.sys 파일)가 실행 파일에 내장되어 있음
- 실행 시 자동으로 드라이버 압축 해제 및 설치
- 공유 메모리를 통한 커널-사용자 모드 통신

### 3. Common (공유 코드)
**위치**: `Common/`

**역할**:
- 커널과 사용자 모드 간 공유 상수 정의
- 통신 프로토콜 정의 (IOCTL 코드, 디바이스 경로)
- 공유 메모리 구조체 정의
- 유틸리티 함수

---

## 초기화 과정

### 1단계: CanaryMonitor.exe 실행
```
사용자가 관리자 권한으로 CanaryMonitor.exe 실행
```

### 2단계: 드라이버 압축 해제
```cpp
Driver::Extract()
```
- 실행 파일에 내장된 `.sys` 드라이버 파일을 임시 디렉토리에 압축 해제
- `%TEMP%\MinifilterDriver.sys` 생성

### 3단계: 드라이버 설치
```cpp
Driver::Install()
```
- Windows 서비스로 드라이버 등록
- 서비스 이름: `MinifilterDriver`

### 4단계: 드라이버 로드
```cpp
Driver::Load()
```
- 드라이버를 커널에 로드
- 미니필터가 파일 시스템 스택에 등록됨

### 5단계: 통신 채널 설정
```cpp
Driver::Open()           // 커널 포트 연결
Driver::OpenSharedMemory() // 공유 메모리 매핑
```
- 커널과 사용자 모드 간 통신 채널 설정
- 공유 메모리 큐 초기화

### 6단계: 모니터링 시작
```cpp
MainLoop()
```
- 이벤트 대기 루프 시작
- 카나리 파일 접근 이벤트를 기다림

---

## 실시간 모니터링

### 파일 시스템 필터링 스택
```
애플리케이션
    ↓
Win32 API (CreateFile, ReadFile, WriteFile 등)
    ↓
I/O Manager
    ↓
[카나리 미니필터 드라이버] ← 여기서 모든 파일 접근을 가로챔
    ↓
파일 시스템 드라이버 (NTFS, FAT32 등)
    ↓
디스크
```

### 모니터링 로직
1. **파일 이름 패턴 매칭**
   ```cpp
   // MinifilterDriver.cpp
   #define MAGIC_FILENAME_PATTERN L"*\\MZCOMPANY.*"
   ```
   - 모든 파일 접근 시 파일 이름이 패턴과 일치하는지 확인

2. **프로세스 필터링**
   - 시스템 프로세스 (PID < 1000) 제외
   - 시스템 스레드 제외
   - IRQL > PASSIVE_LEVEL 작업 제외

3. **IRP 타입별 처리**
   - 각 IRP 타입에 따라 다른 동작 수행 (아래 섹션 참조)

---

## 탐지 및 대응 흐름

### 전체 흐름도
```
랜섬웨어 프로세스
    ↓
카나리 파일 접근 시도 (예: WriteFile)
    ↓
[커널] MiniFilter 드라이버
    ├─ 파일 이름 패턴 매칭 확인
    ├─ 프로세스 필터링 (시스템 프로세스 제외)
    ├─ IRP 타입 확인
    └─ 공유 메모리 큐에 이벤트 기록
    └─ 이벤트 시그널 전송
    ↓
[사용자 모드] CanaryMonitor
    ├─ 이벤트 수신
    ├─ 프로세스 일시 중지 (NtSuspendProcess)
    ├─ 서명 검증 (신뢰된 프로세스인지 확인)
    ├─ 해시 화이트리스트 검증 (서명 실패 시)
    ├─ 파일 내용 검증 (WRITE/CLEANUP의 경우)
    ├─ 메모리 덤프 생성 (의심스러운 경우)
    └─ 프로세스 재개 또는 영구 중지 결정
```

### 공유 메모리 큐 구조

**Lock-Free Circular Queue** (순환 큐)
- 크기: 32개 슬롯
- 동기화: `InterlockedIncrement` 사용 (스핀락 없음)
- 구조:
  ```cpp
  typedef struct _CANARY_SHARED_QUEUE {
      volatile LONG WritePos;      // 커널이 쓸 위치
      volatile LONG ReadPos;        // 사용자 모드가 읽을 위치
      volatile LONG EventFlag;      // 이벤트 시그널
      ULONG TotalDetections;        // 전체 탐지 횟수
      ULONG OverflowCount;          // 큐 오버플로우 횟수
      CANARY_EVENT Events[32];      // 이벤트 배열
  } CANARY_SHARED_QUEUE;
  ```

**이벤트 데이터 구조**
```cpp
typedef struct _CANARY_EVENT {
    ULONG SuspendedPid;              // 프로세스 ID
    WCHAR ProcessName[64];            // 프로세스 이름
    WCHAR CanaryFilePath[128];        // 카나리 파일 경로
    LARGE_INTEGER DetectionTime;      // 탐지 시각
    ULONG IrpType;                   // IRP 타입
    ULONG FileInformationClass;      // SET_INFORMATION 전용
    ULONG NeedsResume;               // 재개 필요 여부
    ULONG SequenceNumber;            // 순서 보장
} CANARY_EVENT;
```

---

## IRP 타입별 처리

### 1. IRP_MJ_CREATE (파일 열기/생성)
**코드**: `0x00`

**동작**:
- 카나리 파일을 열거나 생성하려고 시도
- **커널**: 이벤트를 큐에 기록 (`NeedsResume=1`)
- **사용자 모드**: 프로세스 일시 중지 → 메모리 덤프 생성 → 프로세스 재개

**용도**: 랜섬웨어가 파일을 열기 시작하는 단계를 탐지

**예시**:
```cmd
type C:\test\MZCOMPANY.DOC
# 또는
notepad C:\test\MZCOMPANY.DOC
```

---

### 2. IRP_MJ_READ (파일 읽기)
**코드**: `0x03`

**동작**:
- 카나리 파일을 읽으려고 시도
- **커널**: 이벤트를 큐에 기록 (`NeedsResume=1`)
- **사용자 모드**: 프로세스 일시 중지 → 메모리 덤프 생성 → 프로세스 재개
- **제한**: 프로세스당 최대 2회까지만 덤프 생성 (오탐 방지)

**용도**: 랜섬웨어가 파일 내용을 읽는 단계를 탐지

**예시**:
```cmd
type C:\test\MZCOMPANY.DOC
```

---

### 3. IRP_MJ_WRITE (파일 쓰기)
**코드**: `0x04`

**동작**:
- 카나리 파일에 데이터를 쓰려고 시도
- **커널**: 이벤트를 큐에 기록 (`NeedsResume=0` - 기본적으로 재개 안 함)
- **사용자 모드**:
  1. 프로세스 일시 중지
  2. **파일 내용 검증** (`VerifyCanaryFile`)
     - 파일의 모든 바이트가 `'A'`인지 확인
     - 변경되지 않았다면 → 프로세스 재개 (오탐)
     - 변경되었다면 → **영구 중지** (랜섬웨어 확정)
  3. 메모리 덤프 생성

**용도**: 랜섬웨어가 파일을 암호화하는 단계를 탐지

**예시**:
```cmd
echo B > C:\test\MZCOMPANY.DOC
# 파일 내용이 'A'에서 'B'로 변경됨 → 영구 중지
```

---

### 4. IRP_MJ_CLEANUP (파일 핸들 닫기)
**코드**: `0x12`

**동작**:
- 파일 핸들을 닫을 때 발생
- **메모리 맵 쓰기**의 경우에도 발생 (메모리에 매핑된 파일을 수정한 후)
- **커널**: 이벤트를 큐에 기록 (`NeedsResume=0`)
- **사용자 모드**:
  1. 프로세스 일시 중지
  2. **파일 내용 검증** (`VerifyCanaryFile`)
     - 변경되지 않았다면 → 프로세스 재개
     - 변경되었다면 → 영구 중지
  3. 메모리 덤프 생성

**용도**: 메모리 맵 파일을 통한 암호화 탐지

**예시**:
```cpp
// C++ 코드 예시
HANDLE hFile = CreateFile(L"C:\\test\\MZCOMPANY.DOC", ...);
HANDLE hMap = CreateFileMapping(hFile, ...);
void* pMem = MapViewOfFile(hMap, ...);
// 메모리에서 파일 수정
memcpy(pMem, "ENCRYPTED_DATA", ...);
UnmapViewOfFile(pMem);
CloseHandle(hMap);
CloseHandle(hFile);  // ← CLEANUP IRP 발생
```

---

### 5. IRP_MJ_SET_INFORMATION (파일 삭제/이름 변경)
**코드**: `0x06`

**동작**:
- 파일 삭제 또는 이름 변경 시도
- **커널**: **즉시 차단** (`STATUS_ACCESS_DENIED`)
  ```cpp
  Data->IoStatus.Status = STATUS_ACCESS_DENIED;
  Data->IoStatus.Information = 0;
  return FLT_PREOP_COMPLETE;  // IRP 완료, 더 이상 진행 안 함
  ```
- 이벤트를 큐에 기록 (`NeedsResume=1`)
- **사용자 모드**: 프로세스 일시 중지 → 메모리 덤프 생성 → 프로세스 재개

**FileInformationClass**:
- `13` 또는 `64`: 파일 삭제 (`FileDispositionInformation`)
- `10` 또는 `65`: 파일 이름 변경 (`FileRenameInformation`)

**용도**: 랜섬웨어가 파일을 삭제하거나 이름을 변경하려는 시도 탐지

**예시**:
```cmd
del C:\test\MZCOMPANY.DOC
# 또는
ren C:\test\MZCOMPANY.DOC MZCOMPANY_renamed.DOC
```

---

## 서명 검증 및 화이트리스트

### 서명 검증 목적
신뢰된 프로세스(예: Windows 시스템 프로세스, 서명된 애플리케이션)는 랜섬웨어로 오탐지되지 않도록 필터링합니다.

### 검증 순서

#### 1단계: Embedded 서명 검증
```cpp
VerifyFileSignature(imagePath, &signatureReason)
```
- 파일에 직접 포함된 디지털 서명 검증
- `WinVerifyTrust` API 사용
- 서명이 유효하면 → **신뢰된 프로세스로 등록** → 덤프 생성 안 함

#### 2단계: 카탈로그 서명 검증
- Embedded 서명이 없거나 실패한 경우
- Windows 카탈로그 파일(.cat)에서 서명 검증
- 카탈로그 서명이 유효하면 → **신뢰된 프로세스로 등록**

#### 3단계: 해시 화이트리스트 검증
- 서명 검증이 모두 실패한 경우
- 파일의 SHA-256 해시 계산
- `hash_whitelist.json` 파일에서 해시 확인
- 화이트리스트에 있으면 → **신뢰된 프로세스로 등록**

### 화이트리스트 파일
**위치**: `hash_whitelist.json`

**형식**:
```json
{
  "process_hashes": [
    "2066651bcba4ba23b79b45c813994fe7e7b71a29e0f50915a9d0681bce4d4a50",
    "3a39b900e3bfbf384acd13f0fc2329fa8d42b61e993d8ed5adf3a1428005d26"
  ]
}
```

**기본 포함 프로세스**:
- `explorer.exe`
- `svchost.exe`
- `msmpeng.exe` (Windows Defender)
- `SearchIndexer.exe`
- `SearchProtocolHost.exe`

### 신뢰된 프로세스 추적
```cpp
g_TrustedTracker.MarkAsTrusted(pid, imagePath);
```
- 한 번 신뢰된 프로세스로 등록되면, 이후 이벤트는 자동으로 필터링됨
- 로그 출력 없이 조기 종료

---

## 메모리 덤프 생성

### 덤프 생성 조건
1. 서명 검증 실패 (신뢰되지 않은 프로세스)
2. 해시 화이트리스트에도 없음
3. 파일 내용이 변경되었거나 (WRITE/CLEANUP), 의심스러운 작업 수행 (CREATE/READ/SET_INFORMATION)

### 덤프 파일 위치
```
%TEMP%\canary_dump_<PID>_<시리얼번호>.dmp
```

**예시**:
```
C:\Users\사용자\AppData\Local\Temp\canary_dump_1234_1.dmp
```

### 덤프 타입
```cpp
MINIDUMP_TYPE::MiniDumpNormal
MINIDUMP_TYPE::MiniDumpWithDataSegs
MINIDUMP_TYPE::MiniDumpWithHandleData
MINIDUMP_TYPE::MiniDumpWithFullMemory  // 전체 메모리 포함
```

**포함 내용**:
- 프로세스의 전체 메모리 공간
- 스레드 정보
- 핸들 정보
- 데이터 세그먼트
- **암호화 키** (메모리에 있는 경우)

### 덤프 분석
생성된 덤프 파일을 분석하여:
- 암호화 키 추출
- 랜섬웨어 동작 분석
- 암호화된 파일 복구

**도구**:
- WinDbg
- Volatility
- 커스텀 분석 스크립트

---

## 프로세스 재개 결정

### NeedsResume 플래그
각 IRP 타입에 따라 `NeedsResume` 플래그가 설정됩니다:

| IRP 타입 | NeedsResume | 설명 |
|---------|-------------|------|
| CREATE | `1` | 덤프 생성 후 재개 |
| READ | `1` | 덤프 생성 후 재개 |
| WRITE | `0` | 파일 내용 검증 후 결정 |
| CLEANUP | `0` | 파일 내용 검증 후 결정 |
| SET_INFORMATION | `1` | 덤프 생성 후 재개 (이미 차단됨) |

### 재개 로직

#### 1. NeedsResume = 1인 경우
```cpp
if (needResume == 1) {
    // 항상 재개
    NtResumeProcess(hProcess);
}
```
- CREATE, READ, SET_INFORMATION의 경우
- 덤프 생성 후 프로세스 재개
- 파일이 실제로 변경되지 않았으므로 정상 동작 허용

#### 2. NeedsResume = 0인 경우 (WRITE/CLEANUP)
```cpp
if (needResume == 0) {
    // 파일 내용 검증
    bool isUnchanged = VerifyCanaryFile(filePath);
    
    if (isUnchanged) {
        // 파일이 변경되지 않음 → 오탐 → 재개
        NtResumeProcess(hProcess);
    } else {
        // 파일이 변경됨 → 랜섬웨어 확정 → 영구 중지
        // 프로세스 재개 안 함
    }
}
```

### VerifyCanaryFile 함수
```cpp
bool VerifyCanaryFile(const wchar_t* ntPath)
```
1. NT 경로를 DOS 경로로 변환
   - 예: `\A\MZCOMPANY.DOC` → `C:\A\MZCOMPANY.DOC`
2. 파일 열기
   - `FILE_SHARE_READ | FILE_SHARE_WRITE` 플래그 사용
   - 랜섬웨어가 파일을 잠그고 있어도 열 수 있음
3. 최대 4KB 읽기
4. 모든 바이트가 `'A'` (0x41)인지 확인
5. 하나라도 다르면 `false` 반환 (변경됨)

---

## 실제 동작 시나리오

### 시나리오 1: 정상 프로그램이 카나리 파일 읽기
```
1. notepad.exe가 MZCOMPANY.DOC 열기
2. [커널] CREATE IRP 감지 → 큐에 기록
3. [사용자 모드] 프로세스 일시 중지
4. [사용자 모드] 서명 검증 → notepad.exe는 서명됨 → 신뢰된 프로세스 등록
5. [사용자 모드] 덤프 생성 안 함, 프로세스 재개
6. notepad.exe 정상 동작 계속
```

### 시나리오 2: 랜섬웨어가 카나리 파일 암호화
```
1. ransomware.exe가 MZCOMPANY.DOC 열기
2. [커널] CREATE IRP 감지 → 큐에 기록
3. [사용자 모드] 프로세스 일시 중지
4. [사용자 모드] 서명 검증 실패 → 해시 화이트리스트에도 없음
5. [사용자 모드] 메모리 덤프 생성
6. [사용자 모드] 프로세스 재개 (NeedsResume=1)

7. ransomware.exe가 파일에 암호화된 데이터 쓰기
8. [커널] WRITE IRP 감지 → 큐에 기록
9. [사용자 모드] 프로세스 일시 중지
10. [사용자 모드] VerifyCanaryFile() → 파일 내용이 'A'가 아님 → 변경됨
11. [사용자 모드] 메모리 덤프 생성
12. [사용자 모드] 프로세스 영구 중지 (재개 안 함)
13. ransomware.exe 영구적으로 중지됨
```

### 시나리오 3: 랜섬웨어가 카나리 파일 삭제 시도
```
1. ransomware.exe가 MZCOMPANY.DOC 삭제 시도
2. [커널] SET_INFORMATION IRP 감지 (FileInformationClass=13)
3. [커널] 즉시 차단 (STATUS_ACCESS_DENIED) → 삭제 실패
4. [커널] 큐에 기록
5. [사용자 모드] 프로세스 일시 중지
6. [사용자 모드] 메모리 덤프 생성
7. [사용자 모드] 프로세스 재개 (NeedsResume=1)
8. ransomware.exe는 삭제 실패 상태로 계속 실행 (하지만 파일은 보호됨)
```

---

## 성능 최적화

### Lock-Free 큐
- 스핀락 사용 안 함 → IRQL 문제 방지
- `InterlockedIncrement` 사용 → 원자적 연산
- DISPATCH_LEVEL에서도 안전

### 배치 처리
- 큐에 여러 이벤트가 쌓여있어도 한 번에 처리
- 최대 100개까지 배치 처리 (무한 루프 방지)

### IRP 카운터
- CREATE/READ IRP는 프로세스당 최대 2회까지만 덤프 생성
- 오탐 방지 및 성능 향상

### 신뢰된 프로세스 추적
- 한 번 신뢰된 프로세스는 이후 이벤트 자동 필터링
- 불필요한 처리 방지

---

## 보안 고려사항

### 커널 모드 보안
- 드라이버는 커널 모드에서 실행되므로 최고 권한 보유
- 잘못된 코드는 시스템 크래시(BSOD) 유발 가능
- 테스트 서명 모드 필요 (개발 환경)

### 사용자 모드 보안
- 관리자 권한 필요
- 프로세스 일시 중지는 강력한 권한이 필요함

### 공유 메모리 보안
- Named Section을 통한 커널-사용자 모드 통신
- 경쟁 조건 방지를 위한 원자적 연산 사용

---

## 문제 해결

### 드라이버 로드 실패
- **원인**: 테스트 서명 모드 비활성화
- **해결**: `bcdedit /set testsigning on` 후 재부팅

### 오탐지 발생
- **원인**: 정상 프로그램이 카나리 파일 접근
- **해결**: `hash_whitelist.json`에 해당 프로그램 해시 추가

### 덤프 생성 실패
- **원인**: 디스크 공간 부족 또는 권한 문제
- **해결**: `%TEMP%` 디렉토리 확인 및 관리자 권한 확인

---

## 결론

카나리 드라이버는 랜섬웨어를 실시간으로 탐지하고 차단하는 강력한 시스템입니다. 커널 모드 드라이버를 통해 모든 파일 접근을 모니터링하고, 카나리 파일을 사용하여 랜섬웨어의 암호화 시도를 조기에 감지합니다. 프로세스를 즉시 중지하고 메모리 덤프를 생성함으로써, 암호화 키 복구 및 랜섬웨어 분석이 가능합니다.

**핵심 포인트**:
- ✅ 실시간 파일 시스템 모니터링
- ✅ 즉시 프로세스 중지
- ✅ 메모리 덤프를 통한 키 복구 가능
- ✅ 서명 검증 및 화이트리스트를 통한 오탐 방지
- ✅ 선택적 프로세스 재개 (오탐 시)

---

**작성일**: 2024년
**버전**: 1.0

