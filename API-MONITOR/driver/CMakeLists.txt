# ── Kernel Driver (WDK) ───────────────────────────────────────────────────
#
# 빌드 전제조건:
#   1. Windows Driver Kit (WDK) 설치
#   2. cmake/ 디렉터리에 FindWDK.cmake 배치
#      → https://github.com/SergiusTheBest/FindWDK 에서 다운로드
#   3. cmake 구성 시 WDK 경로 지정 (자동 탐지 또는 아래 변수 설정):
#        cmake -DWDK_ROOT="C:/WDK" ...
#
# 빌드:
#   cmake -B build -A x64
#   cmake --build build --config Release
#   → build/bin/PsSetLoadImageNotifyRoutine.sys

find_package(WDK REQUIRED)

wdk_add_driver(PsSetLoadImageNotifyRoutine
    driver.c
)

target_include_directories(PsSetLoadImageNotifyRoutine PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_SOURCE_DIR}/shared"
)

# WDK 커널 드라이버 표준 설정
set_target_properties(PsSetLoadImageNotifyRoutine PROPERTIES
    SUFFIX ".sys"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

# 드라이버 서명 (테스트 빌드는 test signing 활성화 필요)
# bcdedit /set testsigning on
