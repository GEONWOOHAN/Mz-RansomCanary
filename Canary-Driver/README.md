# Canary Monitor

A Windows kernel-mode minifilter driver for real-time ransomware detection using honeypot (canary) files. Upon canary file access by a suspect process, the driver suspends the process and captures a full memory dump to facilitate encryption key recovery.

> **Note**: This prototype is intended for research purposes and has not been hardened for production deployment.

## System Overview

The system comprises three components operating across the kernel-usermode boundary:

| Component | Execution Context | Role |
|-----------|-------------------|------|
| **MiniFilter** | Kernel | Filesystem minifilter intercepting CREATE, READ, WRITE, CLEANUP, and SET\_INFORMATION IRPs on canary files |
| **CanaryMonitor** | Usermode | Self-extracting executable that installs the driver, consumes detection events from shared memory, and produces memory dumps |
| **Common** | Shared | Shared memory layout, queue structures, constants, and inter-component communication protocol |

### Detection Pipeline

```
Suspect Process
    |
    v
Canary File Access  -->  MiniFilter Driver (kernel)
                              |
                              v
                         IRP Classification + Pattern Match
                              |
                              v
                         Lock-Free Shared Memory Queue
                              |
                              v
                         CanaryMonitor (usermode)
                              |
                              v
                   Suspend --> Verify --> Dump --> Resume / Block
```

### IRP Handling Policy

| IRP Type | Kernel Action | Usermode Action | Resume Policy |
|----------|---------------|-----------------|---------------|
| CREATE | Detect | Suspend → Dump → Resume | Always |
| READ | Detect | Suspend → Dump → Resume | Always |
| WRITE | Detect | Suspend → Verify content → Dump | Only if content unchanged |
| CLEANUP | Detect | Suspend → Verify content → Dump | Only if content unchanged |
| SET\_INFORMATION | **Block** (STATUS\_ACCESS\_DENIED) | Suspend → Dump → Resume | Always |

Content verification reads up to 4 KB of the canary file and confirms that all bytes equal `0x41`. Any deviation indicates encryption activity, in which case the process remains suspended indefinitely.

## Requirements

- Windows 10/11 (x64)
- CMake 3.20+ (3.26+ recommended)
- Visual Studio 2022
- Windows SDK 2022
- Windows Driver Kit (WDK) 2022
- Test signing mode: `bcdedit /set testsigning on`

## Build

```cmd
build.bat [Release|Debug] [x64]
```

Manual invocation:

```cmd
cmake -G "Visual Studio 17 2022" -A x64 -S . -B build
cmake --build build --config Release -- /m
```

Output artifacts:

```
build/MiniFilter/Release/MinifilterDriver.sys    # Kernel-mode minifilter
build/CanaryMonitor/Release/CanaryMonitor.exe    # Usermode monitor (driver embedded)
```

## Deployment

Run `CanaryMonitor.exe` with Administrator privileges. The executable extracts, installs, and starts the minifilter driver automatically.

Canary files must match the pattern `*\MZCOMPANY.*` and be populated with `0x41` bytes:

```cmd
python -c "with open(r'C:\Documents\MZCOMPANY.DOC', 'wb') as f: f.write(b'A' * 1000)"
```

> **Note on `hash_whitelist.json`**: SHA-256 hashes in this file are tied to specific OS builds and Windows Update patch levels. Hashes must be recomputed from the target environment before deployment. Run `Get-FileHash <path> -Algorithm SHA256` (PowerShell) on each whitelisted binary and update the file accordingly.

## License

[Elastic License 2.0](LICENSE)

## Demo

[![Demo Video](https://github.com/calladoum-elastic/canary-driver/assets/85187342/49df767f-24f4-4247-b71a-bb0fa415b5f8)](https://youtu.be/dIUV175EV3Q)
