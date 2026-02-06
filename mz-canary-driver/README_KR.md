# Canary Monitor (카나리 모니터)

[![Build Project](https://github.com/calladoum-elastic/canary-driver/actions/workflows/build.yml/badge.svg)](https://github.com/calladoum-elastic/canary-driver/actions/workflows/build.yml)

## ⚠️ 경고

이 코드는 프로덕션 품질이 아닙니다. 대부분의 코드가 일주일 이내에 개발되었으며, 심각한 테스트가 수행되지 않았습니다.
**사용에 따른 위험은 본인이 감수해야 합니다.**

## 📖 프로젝트 소개

Canary Monitor는 랜섬웨어 탐지를 위한 Windows 커널 모드 드라이버 프로젝트입니다. "카나리 파일"(허니팟 파일)에 대한 접근을 모니터링하여 랜섬웨어를 탐지합니다. 랜섬웨어가 이러한 카나리 파일을 암호화하려고 시도하면, 드라이버가 즉시 프로세스를 일시 중지하고 암호화 키 복구를 위한 메모리 덤프를 생성합니다.

### 주요 기능

- 🎯 **실시간 파일 접근 모니터링**: 특정 패턴의 카나리 파일 접근 감지
- 🛑 **프로세스 즉시 중지**: 의심스러운 프로세스를 즉시 일시 중지
- 💾 **전체 메모리 덤프**: 암호화 키 복구를 위한 프로세스 메모리 덤프 생성
- 🔐 **암호화 키 보존**: 랜섬웨어의 암호화 키를 메모리에서 추출 가능

## 🚀 빠른 시작

### 사전 요구사항

- CMake 3.26 이상
- Visual Studio 2022
- Windows SDK 2022
- Windows Driver Kit (WDK) 2022
- C++20 지원

### 빌드 방법

#### 방법 1: 빌드 스크립트 사용 (권장)

```cmd
build.bat
```

선택적으로 구성 및 아키텍처를 지정할 수 있습니다:

```cmd
build.bat Release x64
build.bat Debug x64
```

#### 방법 2: CMake 수동 빌드

```cmd
git clone https://github.com/calladoum-elastic/canary-driver
cd canary-driver
mkdir build
cmake -B ./build -S . -A x64
cmake --build ./build --config Release
```

### 설치 및 실행

빌드된 `CanaryMonitor.exe` 바이너리는 드라이버가 내장되어 있으며, 실행 시 자동으로 압축 해제 및 설치됩니다.

```cmd
# 관리자 권한으로 실행 필요
CanaryMonitor.exe
```

**참고**: GitHub Actions 아티팩트에서 미리 빌드된 바이너리를 다운로드할 수도 있습니다.

## 🏗️ 아키텍처

### 시스템 구성 요소

프로젝트는 세 가지 주요 구성 요소로 이루어져 있습니다:

#### 1. **MiniFilter (커널 드라이버)**
- 파일 시스템 미니필터 드라이버
- `IRP_MJ_CREATE` 작업을 모니터링하여 파일 접근 감지
- 카나리 파일 패턴: `*\123456890_CANARYMAGIC_123456890.DOC`
- 쓰기/삭제 시도 시 프로세스 일시 중지
- 위치: `MiniFilter/` 디렉토리

#### 2. **CanaryMonitor (사용자 모드 애플리케이션)**
- 드라이버(.sys 파일)가 내장된 자동 압축 해제 실행 파일
- 런타임에 미니필터 드라이버 설치 및 로드
- 통신 포트를 통한 커널 이벤트 모니터링
- 중지된 랜섬웨어 프로세스의 전체 메모리 덤프 생성
- 위치: `CanaryMonitor/` 디렉토리

#### 3. **Common (공유 코드)**
- 공유 상수, 유틸리티 및 로깅 함수
- 통신 프로토콜 정의 (IOCTL 코드, 디바이스 경로)
- 커널 및 사용자 모드 구성 요소 모두에서 사용
- 위치: `Common/` 디렉토리

### 동작 흐름

```
랜섬웨어 프로세스
    ↓
파일 접근 시도
    ↓
미니필터 드라이버 (패턴 매칭)
    ↓
프로세스 일시 중지
    ↓
이벤트 신호 전송
    ↓
CanaryMonitor (사용자 모드)
    ↓
메모리 덤프 생성
    ↓
암호화 키 복구 가능
```

## 🔧 기술 세부사항

### 카나리 파일 패턴

드라이버는 다음 패턴과 일치하는 파일을 모니터링합니다:
```
*\123456890_CANARYMAGIC_123456890.DOC
```

### 필터링 정책

드라이버는 다음을 필터링하여 오탐을 방지합니다:
- 시스템 프로세스 (PID < 1000)
- 읽기 전용 파일 접근
- 시스템 스레드
- IRQL > PASSIVE_LEVEL 작업

### 메모리 덤프 유형

전체 메모리 덤프는 다음 플래그로 생성됩니다:
- `MiniDumpNormal`
- `MiniDumpWithDataSegs`
- `MiniDumpWithHandleData`
- `MiniDumpWithFullMemory`

이를 통해 프로세스 메모리에 있는 암호화 키를 캡처할 수 있습니다.

### 통신 프로토콜 (IOCTL)

커널-사용자 모드 간 통신을 위한 IOCTL 명령:
- `SetActivityEvent (0x801)`: 알림을 위한 사용자 모드 이벤트 핸들 등록
- `GetSuspendedPid (0x802)`: 일시 중지된 프로세스의 PID 가져오기

## 📁 빌드 아티팩트

빌드 후 생성되는 파일:
```
build/
├── MiniFilter/[Config]/
│   ├── MinifilterDriver.sys     # 커널 드라이버
│   └── MinifilterDriver.inf     # 드라이버 설치 파일
└── CanaryMonitor/[Config]/
    └── CanaryMonitor.exe        # 사용자 모드 애플리케이션 (드라이버 내장)
```

## 🎬 데모

[![데모 비디오](https://github.com/calladoum-elastic/canary-driver/assets/85187342/49df767f-24f4-4247-b71a-bb0fa415b5f8)](https://youtu.be/dIUV175EV3Q)

## 🛠️ 개발 가이드

### 카나리 패턴 수정

카나리 파일 패턴을 변경하려면 `MinifilterDriver.cpp`의 `MAGIC_FILENAME_PATTERN`을 수정하세요.

### 새로운 IOCTL 명령 추가

1. `Common/Constants.hpp`에 IOCTL 코드 정의
2. `MinifilterDriver.cpp`의 `PortMessageCallback()`에 핸들러 추가
3. CanaryMonitor 사용자 모드 앱에 해당 호출 추가

### 드라이버 서명

빌드 프로세스는 자동으로 테스트용 자체 서명 인증서를 생성하고 드라이버에 서명합니다.

## 📝 라이선스

Elastic v2 License

## 🔗 관련 링크

- [GitHub Repository](https://github.com/calladoum-elastic/canary-driver)
- [Build Status](https://github.com/calladoum-elastic/canary-driver/actions/workflows/build.yml)

## ⚙️ 시스템 요구사항

- Windows 10/11 (64비트)
- 관리자 권한
- 테스트 서명 모드 활성화 (개발 환경)

## 🙏 기여

이 프로젝트는 실험적 프로젝트입니다. 프로덕션 환경에서 사용하지 마세요.

---

**작성자**: Christophe Alladoum
**프로젝트 버전**: 0.1.0
