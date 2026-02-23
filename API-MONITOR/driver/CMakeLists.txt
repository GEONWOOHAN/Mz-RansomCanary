# ── Kernel Driver (WDK) ───────────────────────────────────────────────────

find_package(WDK REQUIRED)

wdk_add_driver(PsSetLoadImageNotifyRoutine
    driver.c
)

target_include_directories(PsSetLoadImageNotifyRoutine PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_SOURCE_DIR}/shared"
)

set_target_properties(PsSetLoadImageNotifyRoutine PROPERTIES
    SUFFIX ".sys"
    RUNTIME_OUTPUT_DIRECTORY         "${CMAKE_BINARY_DIR}/bin"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/bin/Release"
    RUNTIME_OUTPUT_DIRECTORY_DEBUG   "${CMAKE_BINARY_DIR}/bin/Debug"
)

target_compile_definitions(PsSetLoadImageNotifyRoutine PRIVATE
    _KERNEL_MODE=1
    NTDDI_VERSION=0x0A000008
    _WIN32_WINNT=0x0A00
)

# ── Auto test-signing (post-build) ────────────────────────────────────────
# Requires: bcdedit /set testsigning on  + reboot + run build as Administrator

set(SIGN_SCRIPT "${CMAKE_CURRENT_BINARY_DIR}/sign_driver.ps1")

file(WRITE "${SIGN_SCRIPT}" [=[
param([string]$SysPath)

$ErrorActionPreference = "Stop"

# 1. Create or reuse test certificate
$cn = "MZTestDriver"
$cert = Get-ChildItem Cert:\LocalMachine\My |
        Where-Object { $_.Subject -eq "CN=$cn" } |
        Select-Object -First 1
if (-not $cert) {
    Write-Host "[SIGN] Creating test certificate '$cn'..."
    $cert = New-SelfSignedCertificate `
        -Subject "CN=$cn" `
        -Type CodeSigning `
        -CertStoreLocation "Cert:\LocalMachine\My" `
        -KeyUsage DigitalSignature `
        -KeyAlgorithm RSA `
        -KeyLength 2048 `
        -HashAlgorithm SHA256 `
        -NotAfter (Get-Date).AddYears(10)
} else {
    Write-Host "[SIGN] Reusing certificate '$cn' (thumbprint: $($cert.Thumbprint))"
}

# 2. Install into Root + TrustedPublisher (idempotent)
foreach ($storeName in @("Root", "TrustedPublisher")) {
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, "LocalMachine")
    $store.Open("ReadWrite")
    $existing = $store.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }
    if (-not $existing) {
        Write-Host "[SIGN] Installing cert into $storeName store..."
        $store.Add($cert)
    }
    $store.Close()
}

# 3. Locate signtool.exe
$signtool = $null
$sdkRoots = @(
    "C:\Program Files (x86)\Windows Kits\10\bin",
    "C:\Program Files\Windows Kits\10\bin"
)
foreach ($root in $sdkRoots) {
    if (Test-Path $root) {
        $found = Get-ChildItem -Path $root -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
                 Where-Object { $_.FullName -match "x64" } |
                 Sort-Object FullName -Descending |
                 Select-Object -First 1
        if ($found) { $signtool = $found.FullName; break }
    }
}
if (-not $signtool) {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { $signtool = $cmd.Source }
}
if (-not $signtool) {
    Write-Error "[SIGN] signtool.exe not found. Install Windows SDK."
    exit 1
}
Write-Host "[SIGN] signtool: $signtool"

# 4. Sign the .sys
Write-Host "[SIGN] Signing: $SysPath"
& $signtool sign /fd SHA256 /ph /sm /a /n $cn /t "http://timestamp.digicert.com" "$SysPath"
if ($LASTEXITCODE -ne 0) {
    Write-Warning "[SIGN] Timestamp unavailable, retrying without /t ..."
    & $signtool sign /fd SHA256 /ph /sm /a /n $cn "$SysPath"
}
if ($LASTEXITCODE -eq 0) {
    Write-Host "[SIGN] Driver signed successfully."
} else {
    Write-Error "[SIGN] signtool failed (exit $LASTEXITCODE)"
    exit 1
}
]=])

add_custom_command(TARGET PsSetLoadImageNotifyRoutine POST_BUILD
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass -File "${SIGN_SCRIPT}"
            -SysPath "$<TARGET_FILE:PsSetLoadImageNotifyRoutine>"
    COMMENT "Test-signing PsSetLoadImageNotifyRoutine.sys ..."
    VERBATIM
)
