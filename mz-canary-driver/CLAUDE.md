# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Canary Monitor is a Windows kernel-mode driver project designed to detect and **block** ransomware by monitoring access to "canary files" (honeypot files). The driver uses a lock-free circular queue to handle high-frequency IRP events and blocks DELETE/RENAME operations to preserve canary files. Usermode performs file content verification for WRITE/CLEANUP operations and creates memory dumps for forensic analysis.

**Warning**: This is not production quality code. Most of this code was developed in under a week with no serious testing. Use at own risk.

**Key Features:**
- **DELETE/RENAME Blocking**: Delete/rename operations blocked at kernel level to preserve canary files
- **Lock-Free Circular Queue**: 32-slot ring buffer prevents race conditions during burst IRP events
- **Usermode File Verification**: Content validation performed in usermode to avoid IRQL issues
- **Conditional Process Resumption**: WRITE/CLEANUP verify content before deciding to resume

## Build Commands

### Quick Build (Recommended)
```cmd
build.bat
```

The build script accepts optional parameters:
```cmd
build.bat [Configuration] [Architecture]
# Examples:
build.bat Release x64
build.bat Debug x64
```

### Manual Build with CMake
```cmd
cmake -G "Visual Studio 17 2022" -A x64 -S . -B build
cmake --build build --config Release -- /m
```

### Build Requirements
- CMake 3.26+
- Visual Studio 2022
- Windows SDK 2022
- Windows Driver Kit (WDK) 2022
- C++20 support

### Running the Monitor
After building, run CanaryMonitor.exe with administrator privileges:
```cmd
# Navigate to build directory
cd build\CanaryMonitor\Release

# Run as administrator (required for driver installation)
.\CanaryMonitor.exe
```

The executable will:
1. Extract the embedded driver (.sys file)
2. Install and load the minifilter driver
3. Start monitoring for canary file access
4. Create memory dumps when ransomware is detected

## Architecture

### Three-Component System

1. **MiniFilter (Kernel Driver)** - `MiniFilter/`
   - Filesystem minifilter driver that monitors five IRP operations:
     - `IRP_MJ_CREATE`: Detects file open/create → Usermode suspend → Resume after dump
     - `IRP_MJ_READ`: Detects file read → Usermode suspend → Resume after dump
     - `IRP_MJ_WRITE`: Detects file write → Usermode suspend + verify → Resume only if unchanged
     - `IRP_MJ_CLEANUP`: Detects handle close (memory-mapped writes) → Usermode verifies content → Resume only if unchanged
     - `IRP_MJ_SET_INFORMATION`: **Blocks DELETE/RENAME immediately** (`STATUS_ACCESS_DENIED`) → Usermode suspend → Resume after dump
   - Canary file pattern: `*\MZCOMPANY.DOC*`
   - **IRP Blocking**: Only DELETE/RENAME blocked at kernel level using `FLT_PREOP_COMPLETE`
   - **Content verification**: Performed in usermode for WRITE/CLEANUP to avoid IRQL issues (expects all bytes to be 'A'/0x41)
   - **Lock-free queue**: Uses circular buffer with `InterlockedIncrement` for producer-consumer synchronization
   - Key file: [MinifilterDriver.cpp](MiniFilter/MinifilterDriver.cpp)

2. **CanaryMonitor (Usermode Application)** - `CanaryMonitor/`
   - Self-extracting executable containing embedded driver (.sys file)
   - Installs and loads the minifilter driver at runtime
   - **Circular queue consumer**: Processes events in batch from kernel queue
   - **Process suspension**: Uses `NtSuspendProcess()` API
   - **File verification**: `VerifyCanaryFile()` checks if all bytes are 'A' (0x41)
   - **Memory dumps**: Creates full dumps with `MiniDumpWriteDump()`
   - **Selective resumption**: Resumes process based on `NeedsResume` flag
   - Key file: [CanaryMonitor.cpp](CanaryMonitor/CanaryMonitor.cpp)

3. **Common (Shared Code)** - `Common/`
   - [SharedMemory.hpp](Common/SharedMemory.hpp): **Circular queue structure** (`CANARY_SHARED_QUEUE`)
     - 32-slot ring buffer with `WritePos`/`ReadPos` atomic counters
     - `CANARY_EVENT` structure: PID, process name, file path, IRP type, timestamps
     - Lock-free synchronization using `InterlockedIncrement`/`InterlockedExchange`
   - [Constants.hpp](Common/Constants.hpp): Device paths and IOCTL codes
   - Used by both kernel and usermode components

### Detection Flow

**Create Operation (IRP_MJ_CREATE)**:
```
Ransomware → Opens/Creates Canary File → Minifilter Driver → Logs Access → Suspend Process
                                              ↓
                                   Write to Shared Memory (NeedsResume=1) → Signal Event
                                              ↓
                            CanaryMonitor → Create Memory Dump → Resume Process
```

**Read Operation (IRP_MJ_READ)**:
```
Ransomware → Reads Canary File → Minifilter Driver → Logs Read → Suspend Process
                                              ↓
                                   Write to Shared Memory (NeedsResume=1) → Signal Event
                                              ↓
                            CanaryMonitor → Create Memory Dump → Resume Process
```

**Write Operation (IRP_MJ_WRITE)**:
```
Ransomware → Writes to Canary File → PRE-WRITE Hook → Write to Queue → Signal Event
                                              ↓
                            CanaryMonitor → Suspend Process → VerifyCanaryFile()
                                              ↓
                                    Content Changed? (non-'A' bytes)
                                              ↓
                                   YES: Create Dump → NO RESUME (permanent suspension)
                                   NO: Resume Process (false alarm)
```

**Cleanup Operation (IRP_MJ_CLEANUP)** (memory-mapped writes):
```
Ransomware → Memory-Mapped Write → File Handle Closes → Cleanup Hook
                                              ↓
                                   Write to Queue → Signal Event
                                              ↓
                            CanaryMonitor → Suspend Process → VerifyCanaryFile()
                                              ↓
                                    Content Changed? (non-'A' bytes)
                                              ↓
                                   YES: Create Dump → NO RESUME (permanent suspension)
                                   NO: Resume Process (false alarm)
```

**Set Information Operation (IRP_MJ_SET_INFORMATION)** - **DELETE/RENAME BLOCKED**:
```
Ransomware → Attempts Delete/Rename → PRE-SETINFO Hook → **IRP BLOCKED** (STATUS_ACCESS_DENIED)
                                              ↓
                                   Write to Queue (NeedsResume=1) → Signal Event
                                              ↓
                            CanaryMonitor → Suspend Process → Create Memory Dump → Resume Process

**Result**: Delete/Rename never executes, canary file preserved
```

### Kernel-Usermode Communication

**Primary Method: Shared Memory Circular Queue**
- **Queue Structure**: `CANARY_SHARED_QUEUE` (32-slot ring buffer)
  - Size: 32KB (`SHARED_MEMORY_SIZE`), 32 events (`CANARY_QUEUE_SIZE`)
  - Shared section: `\BaseNamedObjects\CanaryMonitorSharedMem` (kernel) / `Global\CanaryMonitorSharedMem` (usermode)
  - Structure defined in [Common/SharedMemory.hpp](Common/SharedMemory.hpp)

- **Producer-Consumer Pattern**:
  - `WritePos`: Kernel writes here (atomic increment: `InterlockedIncrement`)
  - `ReadPos`: Usermode reads here (batch processing)
  - `EventFlag`: Signal flag for usermode notification
  - `OverflowCount`: Tracks queue overflow events

- **Event Data** (`CANARY_EVENT` per slot):
  - `SuspendedPid`: PID of the detected process
  - `ProcessName[64]`: Process executable name
  - `CanaryFilePath[128]`: NT path to canary file
  - `DetectionTime`: Timestamp (LARGE_INTEGER)
  - `IrpType`: IRP major function code (0x00=CREATE, 0x03=READ, 0x04=WRITE, 0x12=CLEANUP, 0x06=SETINFO)
  - `FileInformationClass`: For SETINFO (13=Delete, 10=Rename)
  - `NeedsResume`: Resume flag (1=resume after dump, 0=permanent suspension)
  - `SequenceNumber`: Ordering guarantee

**Legacy Method: IOCTL Commands**
Defined in [Common/Constants.hpp](Common/Constants.hpp:4-7):
- `SetActivityEvent (0x801)`: Register usermode event handle for notifications (still used for backward compatibility)

## Important Technical Details

### Canary File Pattern
The driver monitors for files matching: `*\MZCOMPANY.DOC*`
Defined in [MinifilterDriver.cpp:14](MiniFilter/MinifilterDriver.cpp#L14)

### Content-Based Detection
**Usermode verification** (not kernel) to avoid IRQL issues:
- **Expected content**: All bytes should be 'A' (0x41) in the canary file
- **Detection trigger**: Any non-'A' byte indicates ransomware encryption
- **Verification function**: `VerifyCanaryFile()` in [CanaryMonitor.cpp](CanaryMonitor/CanaryMonitor.cpp)
  - Converts NT path to DOS path (e.g., `\A\MZCOMPANY.DOC` → `C:\A\MZCOMPANY.DOC`)
  - Opens file with `FILE_SHARE_READ | FILE_SHARE_WRITE` (works even if ransomware has handle)
  - Reads up to 4KB and scans for non-'A' bytes
  - Returns `false` if content changed (triggers permanent suspension)

### Delete/Rename Detection and Blocking
**IRPs are blocked immediately at kernel level** via `IRP_MJ_SET_INFORMATION`:
- **File Deletion**: Detects `FileDispositionInformation` (class 13) → **BLOCKED**
- **File Rename**: Detects `FileRenameInformation` (class 10) → **BLOCKED**
- **Implementation**: `MinifilterDriverPreSetInformationOperation()` callback
- **Blocking mechanism**:
  ```cpp
  Data->IoStatus.Status = STATUS_ACCESS_DENIED;
  Data->IoStatus.Information = 0;
  return FLT_PREOP_COMPLETE;  // Prevents IRP from executing
  ```
- Process is suspended and `FileInformationClass` is recorded in queue for forensic analysis
- Process is resumed after memory dump (`NeedsResume=1`)

### IRP Operation Callbacks
Five callbacks registered in [MinifilterDriver.cpp](MiniFilter/MinifilterDriver.cpp) callback array:

| IRP Type | Callback | Behavior | Return Value | Resume? |
|----------|----------|----------|--------------|---------|
| `IRP_MJ_CREATE` | `MinifilterDriverPreCreateOperation` | Detect only | `FLT_PREOP_SUCCESS_NO_CALLBACK` | Yes (NeedsResume=1) |
| `IRP_MJ_READ` | `MinifilterDriverPreReadOperation` | Detect only | `FLT_PREOP_SUCCESS_NO_CALLBACK` | Yes (NeedsResume=1) |
| `IRP_MJ_WRITE` | `MinifilterDriverPreWriteOperation` | Detect, usermode verifies | `FLT_PREOP_SUCCESS_NO_CALLBACK` | Conditional |
| `IRP_MJ_CLEANUP` | `MinifilterDriverPreCleanupOperation` | Detect, usermode verifies | `FLT_PREOP_SUCCESS_NO_CALLBACK` | Conditional |
| `IRP_MJ_SET_INFORMATION` | `MinifilterDriverPreSetInformationOperation` | **BLOCK** DELETE/RENAME | `FLT_PREOP_COMPLETE` | Yes (NeedsResume=1) |

**Critical Implementation Details:**
- **WRITE/CLEANUP**: Allow operation → Usermode verifies content → Resume only if content unchanged
- **DELETE/RENAME**: PRE-operation blocks immediately with `STATUS_ACCESS_DENIED` (preserves canary file)
- **Verification logic**: Usermode reads file and checks if all bytes are 'A' (0x41)

### Process Whitelist
The driver includes a whitelist to prevent false positives from legitimate system processes:
- System processes (PID < 1000)
- `explorer.exe`, `System`, `svchost.exe`
- Windows Defender (`MsMpEng.exe`)
- Windows Search (`SearchIndexer.exe`, `SearchProtocolHost.exe`)

Defined in [MinifilterDriver.cpp:19-27](MiniFilter/MinifilterDriver.cpp#L19)
Whitelist check function: `IsProcessWhitelisted()` in [MinifilterDriver.cpp:177-205](MiniFilter/MinifilterDriver.cpp#L177)

### Driver Signing
The build process automatically creates a self-signed test certificate and signs the driver.
See [MiniFilter/CMakeLists.txt:22-38](MiniFilter/CMakeLists.txt#L22) for the signing process.

### Shared Memory Synchronization (Lock-Free Circular Queue)
**Producer (Kernel):**
1. Atomically increment `WritePos`: `LONG pos = InterlockedIncrement(&WritePos) - 1`
2. Calculate index: `index = pos % CANARY_QUEUE_SIZE`
3. Check overflow: `if (pos - ReadPos >= CANARY_QUEUE_SIZE) { overflow++ }`
4. Write event data to `Events[index]`
5. Signal usermode: `InterlockedExchange(&EventFlag, 1)` + `KeSetEvent()`

**Consumer (Usermode):**
1. Wait on event: `WaitForSingleObject(hActivityEvent, 100ms)`
2. Read positions: `currentRead = ReadPos`, `currentWrite = WritePos`
3. Batch process: `while (currentRead < currentWrite)`
   - Read `Events[currentRead % CANARY_QUEUE_SIZE]`
   - Increment `ReadPos`
4. Reset event: `ResetEvent(hActivityEvent)`

**Key Benefits:**
- No spinlocks (avoids IRQL issues)
- Handles burst IRP events (60+ READ IRPs in 100ms)
- Batch processing reduces context switches
- Overflow tracking for diagnostics

**Note on Selective Process Resumption**:
- `NeedsResume` flag set by kernel, checked by usermode
- Resume behavior:
  - `CREATE/READ/SET_INFORMATION`: NeedsResume=1 → Resume after dump (IRP already blocked or benign)
  - `WRITE`: NeedsResume=0 → **NO RESUME** (IRP blocked, ransomware permanently suspended)
  - `CLEANUP`: Conditional → Resume only if file content unchanged (usermode verifies)
- Implementation: Usermode calls `NtResumeProcess()` if `NeedsResume==1`

### Memory Dump Types
Full memory dumps are created with flags:
- `MiniDumpNormal`
- `MiniDumpWithDataSegs`
- `MiniDumpWithHandleData`
- `MiniDumpWithFullMemory`

This ensures encryption keys present in process memory are captured.

### Build Artifacts
After building, the following files are created:
- `build/MiniFilter/[Config]/MinifilterDriver.sys` - Kernel driver
- `build/MiniFilter/[Config]/MinifilterDriver.inf` - Driver installation file
- `build/CanaryMonitor/[Config]/CanaryMonitor.exe` - Self-extracting usermode app (contains embedded .sys)

To list all build artifacts after building:
```cmd
for /r build %F in (*.sys *.exe *.dll) do @echo %F
```

## Critical Implementation Patterns

### Why POST-WRITE Doesn't Work
**Problem**: POST-WRITE callback runs after write completes, but file is still locked:
- `FltReadFile()` returns `STATUS_FILE_LOCK_CONFLICT (0xC01C0004)`
- Usermode `CreateFile()` fails (file locked by ransomware)
- Cannot verify file content while handle is still open

**Solution**: Use PRE-WRITE for detection + Usermode verification after handle closes:
```cpp
// PRE-WRITE callback: Detect only, allow write
NotifyUsermode(ProcessId, pFileName, IRP_MJ_WRITE, 0);
return FLT_PREOP_SUCCESS_NO_CALLBACK;  // Write proceeds

// Usermode: Suspend process → Wait for handle close → Verify content
```

### Why Spinlocks Cause BSOD
**Problem**: IRP callbacks execute at DISPATCH_LEVEL:
- Spinlock raises IRQL → Tries to access paged memory → `IRQL_NOT_LESS_OR_EQUAL (0xA)` BSOD
- `MmMapViewInSystemSpace` may allocate paged memory

**Solution**: Lock-free queue with Interlocked operations + `__try/__except`:
```cpp
__try {
    LONG pos = InterlockedIncrement(&WritePos) - 1;
    // ... write to queue ...
}
__except (EXCEPTION_EXECUTE_HANDLER) {
    return STATUS_UNSUCCESSFUL;  // Page fault caught
}
```

### Why Single-Slot Shared Memory Fails
**Problem**: Ransomware generates burst IRPs (60+ READ in 100ms):
- Kernel overwrites slot before usermode reads it
- Events lost → dumps not created → ransomware continues

**Solution**: 32-slot circular queue handles burst events without loss

### NT Path vs DOS Path Conversion
Kernel returns NT paths (`\A\MZCOMPANY.DOC`), usermode needs DOS paths (`C:\A\MZCOMPANY.DOC`):
```cpp
// CanaryMonitor.cpp: ConvertNtPathToDosPath()
for (drive = 'A' to 'Z') {
    dosPath = drive + ":" + ntPath;
    if (GetFileAttributes(dosPath) != INVALID) return dosPath;
}
```

## Development Notes

### Modifying the Canary Pattern
To change the monitored file pattern, edit `MAGIC_FILENAME_PATTERN` in [MinifilterDriver.cpp:14](MiniFilter/MinifilterDriver.cpp#L14).

### Modifying Content Verification Logic
**Location**: Usermode `VerifyCanaryFile()` in [CanaryMonitor.cpp](CanaryMonitor/CanaryMonitor.cpp)

To change what constitutes a "legitimate" vs "malicious" file modification:
1. Find `VerifyCanaryFile()` function (not in kernel - usermode only)
2. Current logic: expects all bytes to be 'A' (0x41)
3. Modify the byte comparison loop to match your canary file's expected content
4. Adjust buffer size (currently 4KB) if needed for larger files

**Note**: Content verification is performed in **usermode only** to avoid IRQL issues

### Modifying the Process Whitelist
To add or remove processes from the whitelist:
1. Edit the `ProcessWhitelist[]` array in [MinifilterDriver.cpp:19-27](MiniFilter/MinifilterDriver.cpp#L19)
2. Add process names as strings (e.g., `"myprocess.exe"`)
3. Ensure the array ends with `nullptr` sentinel

### Adding Fields to Shared Memory
1. Define new fields in `CANARY_EVENT` struct in [Common/SharedMemory.hpp](Common/SharedMemory.hpp)
2. Update kernel write logic in `NotifyUsermode()` in [MinifilterDriver.cpp](MiniFilter/MinifilterDriver.cpp)
3. Update usermode read logic in CanaryMonitor `ProcessDetection` section
4. Ensure proper synchronization using atomic operations (`InterlockedIncrement`, `InterlockedExchange`)
5. **Memory size**: Verify total size fits in 32KB (`sizeof(CANARY_SHARED_QUEUE) <= 32768`)

### Adding New IOCTL Commands (Legacy)
1. Define IOCTL code in [Common/Constants.hpp](Common/Constants.hpp)
2. Add handler in `PortMessageCallback()` in [MinifilterDriver.cpp](MiniFilter/MinifilterDriver.cpp)
3. Add corresponding call in CanaryMonitor usermode app

**Note**: Current implementation uses shared memory as primary communication method. IOCTLs are maintained for backward compatibility.

### Adding or Modifying IRP Callbacks
To monitor additional file operations:
1. Add new callback function:
   - PRE: `FLT_PREOP_CALLBACK_STATUS FunctionName(_Inout_ PFLT_CALLBACK_DATA Data, ...)`
   - POST: `FLT_POSTOP_CALLBACK_STATUS FunctionName(_Inout_ PFLT_CALLBACK_DATA Data, ...)`
2. Register in `Callbacks[]` array in [MinifilterDriver.cpp](MiniFilter/MinifilterDriver.cpp)
3. **To block IRP**: Return `FLT_PREOP_COMPLETE` with `Data->IoStatus.Status = STATUS_ACCESS_DENIED`
4. **To allow IRP**: Return `FLT_PREOP_SUCCESS_NO_CALLBACK`
5. Call `NotifyUsermode(ProcessId, pFileName, IrpMajorFunction, FileInfoClass)` to enqueue event
6. Set `NeedsResume` based on desired behavior:
   - `1` = Resume after dump (for benign operations)
   - `0` = Permanent suspension (for malicious operations)

### Testing and Deployment
The driver filters out:
- Whitelisted processes (see Process Whitelist section)
- System processes (PID < 1000, PID 4 = System, PID 0 = Idle)
- System threads (via `PsIsSystemThread()`)
- Operations not matching the canary file pattern

**Five Detection and Blocking Paths**:
1. **CREATE**: Detect only → Usermode suspend → Resume after dump (forensic tracking)
2. **READ**: Detect only → Usermode suspend → Resume after dump (forensic tracking)
3. **WRITE**: Detect only → Usermode suspend + verify → Resume only if unchanged (content validation)
4. **CLEANUP**: Detect only → Usermode verifies content → Resume only if unchanged (catches memory-mapped writes)
5. **DELETE/RENAME**: **BLOCKED** immediately → Usermode suspend → Resume after dump (preserves canary file)

**Test Signing Mode**: For development/testing, Windows must be in test signing mode:
```cmd
bcdedit /set testsigning on
# Reboot required
```

To disable test signing mode:
```cmd
bcdedit /set testsigning off
# Reboot required
```

### Resource Embedding
The driver .sys file is embedded into CanaryMonitor.exe as a resource during build. See:
- [CanaryMonitor/CMakeLists.txt:24-26](CanaryMonitor/CMakeLists.txt#L24) - Resource configuration
- [CanaryMonitor.cpp:68-136](CanaryMonitor/CanaryMonitor.cpp#L68) - Resource extraction logic

## Branch Structure

### Main Branches
- **main**: Stable baseline with basic shared memory communication
- **feature/Suspend_Timing**: Enhanced suspension logic with IRQL-aware work item queuing
- **feature/ALL_IRP**: Complete implementation with Read/Write/Cleanup IRP monitoring and content-based detection
- **optimizing/CanaryMonitorRestart**: Fixed CanaryMonitor restart issues and improved stability
- **optimizing/CanaryMonitor_IRP_ImproveAcurrency**: (Current) Enhanced IRP detection with CREATE and SET_INFORMATION support, selective process resumption

### Key Differences: Current Branch (optimizing/CanaryMonitor_IRP_ImproveAcurrency)
This branch represents the most complete and accurate implementation:

**Architectural Changes from ALL_IRP**:
1. **Five-Phase Detection**: Expanded from 3 IRPs to 5 IRPs (CREATE, READ, WRITE, CLEANUP, SET_INFORMATION)
2. **Selective Process Resumption**: Introduced `NeedsResume` flag to control post-dump process behavior
   - READ/CREATE/SET_INFORMATION: Resume process after memory dump (allows forensic analysis while minimizing disruption)
   - WRITE/CLEANUP: Permanent suspension (prevents encryption from continuing)
3. **Delete/Rename Detection**: Added `IRP_MJ_SET_INFORMATION` monitoring to detect file deletion and rename attempts
4. **Enhanced Shared Memory**: Added `IrpType`, `FileInformationClass`, and `NeedsResume` fields for detailed forensic data
5. **Improved Accuracy**: Better filtering logic to reduce false positives and capture more ransomware behaviors

**Testing the Canary File**:
To test the detection, create a canary file:
```cmd
# Create a file filled with 'A' bytes (expected content)
fsutil file createnew C:\test\MZCOMPANY.DOC 1000
# Fill with 'A' bytes using Python or similar tool
python -c "with open(r'C:\test\MZCOMPANY.DOC', 'wb') as f: f.write(b'A' * 1000)"
```

**Testing Different IRP Operations**:
```cmd
# Test IRP_MJ_CREATE (file open)
type C:\test\MZCOMPANY.DOC
# Process will be suspended → Memory dump created → Process resumed

# Test IRP_MJ_READ (file read)
type C:\test\MZCOMPANY.DOC
# Process will be suspended → Memory dump created → Process resumed

# Test IRP_MJ_WRITE (file modification)
echo B > C:\test\MZCOMPANY.DOC
# Content changes from 'A' to non-'A' bytes
# Process will be suspended → Memory dump created → NO RESUME (permanent suspension)

# Test IRP_MJ_SET_INFORMATION (delete)
del C:\test\MZCOMPANY.DOC
# Process will be suspended → Memory dump created → Process resumed

# Test IRP_MJ_SET_INFORMATION (rename)
ren C:\test\MZCOMPANY.DOC MZCOMPANY_renamed.DOC
# Process will be suspended → Memory dump created → Process resumed
```

## License

Elastic v2 License (see repository for details)
