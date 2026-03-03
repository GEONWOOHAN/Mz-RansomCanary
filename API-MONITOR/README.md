# API-MONITOR

An **API hooking-based ransomware monitoring system** that combines
kernel-mode notifications for cryptographic DLL loads with user-mode API
hooking to detect and analyze ransomware behavior in real time.

------------------------------------------------------------------------

## 📁 Project Structure

    API-MONITOR/
    ├── CMakeLists.txt          # Top-level build configuration (CMake 3.20+)
    ├── cmake/
    │   └── FindWDK.cmake       # Windows Driver Kit discovery module
    ├── shared/
    │   ├── CryptoNotify.h      # Kernel-usermode IPC protocol (IOCTL structures)
    │   └── utils.h             # Common utility functions
    ├── driver/
    │   ├── CMakeLists.txt
    │   └── driver.c            # Kernel-mode minifilter driver (crypto DLL load detection)
    ├── dll/
    │   ├── CMakeLists.txt
    │   ├── dllmain.cpp         # Hook DLL entry point
    │   ├── hooks.cpp/.h        # Detours-based cryptographic API hooks
    │   ├── log.cpp/.h          # In-DLL logging
    │   └── json.h              # Lightweight JSON serialization helper
    └── monitor/
        ├── CMakeLists.txt
        ├── main.cpp            # Monitor entry point and main loop
        ├── driver_ipc.cpp/.h   # Driver service management and IOCTL listener thread
        ├── trust.cpp/.h        # Digital signature verification and SHA-256 whitelist
        ├── analysis.cpp/.h     # Behavioral analysis (Gemini AI, CIRCL Hash Lookup)
        ├── inject.cpp/.h       # DLL injection (CreateRemoteThread / NtCreateThreadEx)
        └── logger.cpp/.h       # Console and file logging

------------------------------------------------------------------------

## 🏗️ Architecture Overview

    ┌─────────────────────────────────────────────────────┐
    │                    monitor.exe                      │
    │  ┌─────────────┐  ┌──────────────┐  ┌────────────┐  │
    │  │  trust.cpp  │  │ analysis.cpp │  │inject.cpp  │  │
    │  │(sig / hash) │  │(Gemini/CIRCL)│  │(DLL inject)│  │
    │  └──────┬──────┘  └──────────────┘  └─────┬──────┘  │
    │         │                                 │         │
    │  ┌──────▼─────────────────────────────────▼──────┐  │
    │  │              driver_ipc.cpp                   │  │
    │  │           (IOCTL listener thread)             │  │
    │  └──────────────────────┬────────────────────────┘  │
    └─────────────────────────┼───────────────────────────┘
                              │ IOCTL (CryptoNotify)
                  ┌───────────▼────────────┐
                  │       driver.c         │
                  │  (kernel minifilter)   │
                  │  Crypto DLL load alert │
                  └────────────────────────┘
                              │ (DLL injection)
                  ┌───────────▼────────────┐
                  │       hook.dll         │
                  │  CryptGenRandom        │
                  │  BCryptGenRandom       │
                  │  CryptSetKeyParam ...  │
                  └────────────────────────┘

------------------------------------------------------------------------

## ⚙️ Module Descriptions

### `driver/` --- Kernel-Mode Minifilter Driver

-   Registers kernel callbacks (e.g., `PsSetLoadImageNotifyRoutine`) to
    detect when a target process loads a cryptographic DLL
    (`advapi32.dll`, `bcrypt.dll`, etc.)
-   Delivers events to the user-mode monitor via the
    `IOCTL_GET_CRYPTO_NOTIFICATION` control code

### `dll/` --- Hook DLL

-   Uses **Microsoft Detours** to intercept the following Win32
    cryptographic APIs:
    -   `CryptGenRandom`, `BCryptGenRandom` --- random number generation
        (key generation detection)
    -   `CryptSetKeyParam`, `CryptGetKeyParam` --- key parameter
        manipulation
    -   `CryptExportKey`, `CryptImportKey` --- key export / import
-   Captured hook data is written to a local JSON log file

### `monitor/` --- Monitor Process (User Mode)

  -----------------------------------------------------------------------
  File                                Responsibility
  ----------------------------------- -----------------------------------
  `main.cpp`                          Entry point. Acquires
                                      `SeDebugPrivilege`, loads
                                      whitelist, connects to driver,
                                      launches canary process

  `driver_ipc.cpp`                    Installs/starts the driver service;
                                      runs an IOCTL polling thread

  `trust.cpp`                         Authenticode digital signature
                                      verification, SHA-256 hash
                                      computation, and whitelist lookup

  `analysis.cpp`                      Copies suspicious process exe →
                                      Gemini AI static analysis → CIRCL
                                      hashlookup.circl.lu reputation
                                      query

  `inject.cpp`                        Injects the hook DLL into a target
                                      process via `CreateRemoteThread` /
                                      `NtCreateThreadEx`

  `logger.cpp`                        Simultaneous console and file
                                      logging
  -----------------------------------------------------------------------

### `shared/` --- Shared Headers

-   `CryptoNotify.h`: IOCTL code and `CRYPTO_NOTIFICATION` structure
    shared between the driver and the monitor
-   `utils.h`: Common utilities such as string conversion helpers

------------------------------------------------------------------------

## 🔧 Build Instructions

### Prerequisites

  ------------------------------------------------------------------------------
  Tool                                Notes
  ----------------------------------- ------------------------------------------
  **Visual Studio 2022**              C++ workload + Windows SDK required

  **CMake 3.20+**                     [cmake.org](https://cmake.org/download/)

  **Windows Driver Kit (WDK)**        Must match the installed Windows SDK
                                      version

  **Microsoft Detours (via vcpkg)**   See step below
  ------------------------------------------------------------------------------

> All build commands must be run from **x64 Native Tools Command Prompt
> for VS 2022** as **Administrator**.

------------------------------------------------------------------------

## 📦 Installing vcpkg (Required for Detours)

If `vcpkg.exe` is not already installed, follow the steps below.

### 1️⃣ Install Git (if not installed)

Download from:\
https://git-scm.com/download/win

Verify installation:

``` cmd
git --version
```

------------------------------------------------------------------------

### 2️⃣ Clone the vcpkg repository

``` cmd
cd C:\
git clone https://github.com/microsoft/vcpkg.git
```

This will create:

    C:\vcpkg

------------------------------------------------------------------------

### 3️⃣ Bootstrap vcpkg

``` cmd
cd C:\vcpkg
bootstrap-vcpkg.bat
```

After completion, the following file will be generated:

    C:\vcpkg\vcpkg.exe

------------------------------------------------------------------------

### 4️⃣ (Recommended) Add vcpkg to PATH

Add:

    C:\vcpkg

to your system **Environment Variables → Path**

Then verify:

``` cmd
vcpkg version
```

------------------------------------------------------------------------

### 5️⃣ (Optional but Recommended) Integrate with CMake

``` cmd
vcpkg integrate install
```

------------------------------------------------------------------------

### Step 1 --- Install Detours via vcpkg

``` cmd
vcpkg\vcpkg.exe install detours:x64-windows
vcpkg\vcpkg.exe install detours:x86-windows
```

> Replace `vcpkg\vcpkg.exe` with the full path to your vcpkg
> installation if needed.

------------------------------------------------------------------------

### Step 2 --- Enable Test Signing Mode *(one-time, requires reboot)*

``` cmd
bcdedit /set testsigning on
shutdown /r /t 0
```

> After reboot, "Test Mode" watermark will appear on the desktop. This
> is required to load the self-signed kernel driver.

------------------------------------------------------------------------

### Step 3 --- 64-bit Build *(monitor.exe + 64.dll + driver .sys)*

``` cmd
cmake -B build64 -A x64 -DCMAKE_TOOLCHAIN_FILE="C:/vcpkg/scripts/buildsystems/vcpkg.cmake"

cmake --build build64 --config Release
```

After the build completes, sign the kernel driver:

``` cmd
powershell -NoProfile -ExecutionPolicy Bypass -File build64\driver\sign_driver.ps1 -SysPath build64\bin\Release\PsSetLoadImageNotifyRoutine.sys
```

> The signing script automatically creates a self-signed test
> certificate (`MZTestDriver`) and installs it into the system
> certificate stores. Subsequent builds reuse the existing certificate.

------------------------------------------------------------------------

### Step 4 --- 32-bit Build *(32.dll only)*

``` cmd
cmake -B build32 -A Win32 -DCMAKE_TOOLCHAIN_FILE="C:/vcpkg/scripts/buildsystems/vcpkg.cmake"

cmake --build build32 --config Release --target hookdll
```

------------------------------------------------------------------------

### 📦 Build Outputs

    build64/bin/Release/
      ├── monitor.exe                       # User-mode monitor process
      ├── 64.dll                            # Hook DLL for 64-bit target processes
      └── PsSetLoadImageNotifyRoutine.sys   # Kernel-mode driver (signed)

    build32/bin/Release/
      └── 32.dll                            # Hook DLL for 32-bit target processes

> **Note**: Building `driver/` requires WDK and administrator
> privileges. The driver signing step requires the machine to be in test
> signing mode.

------------------------------------------------------------------------

## 🚀 Running

1.  **Run as Administrator** from the directory containing all build
    outputs:

    ``` cmd
    monitor.exe
    ```

2.  **Exit**: Press `ESC`

------------------------------------------------------------------------

## 🔬 Detection Flow

1.  Kernel driver detects a cryptographic DLL load in a target process →
    notifies the monitor via IOCTL
2.  Monitor verifies the process's **digital signature** and **SHA-256
    hash** against the whitelist
3.  If the process is untrusted:
    -   Copies the executable to an isolated path
    -   Runs **Gemini AI** static analysis
    -   Queries the **CIRCL Hash Lookup API** for reputation data
    -   Injects the hook DLL to trace cryptographic API behavior
4.  Results are saved as JSON logs; **canarymonitor.exe** uses the data
    for final ransomware verdict

------------------------------------------------------------------------

## ⚠️ Disclaimer

-   This tool is developed for **security research and educational
    purposes only**.
-   It includes a kernel driver --- always run in a **test environment
    (VM recommended)**.
-   When analyzing real ransomware samples, use an **isolated network
    environment**.

------------------------------------------------------------------------
