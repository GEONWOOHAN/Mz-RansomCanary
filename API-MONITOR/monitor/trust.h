#pragma once

/*
 * trust.h — Process trust evaluation: digital-signature verification,
 *            SHA-256 computation, and hash-based whitelist lookup.
 */

#include <windows.h>
#include <string>

struct SignatureVerifyResult {
    bool isValid;
    bool isSigned;
    LONG errorCode;
    std::string errorMsg;
};

bool ComputeFileSHA256(const std::wstring& filePath, BYTE* hash, DWORD hashSize);
SignatureVerifyResult VerifyDigitalSignature(const std::wstring& filePath);
SignatureVerifyResult VerifyProcessSignature(HANDLE hProcess, DWORD pid);

void InitializeWhitelist();
bool IsHashInWhitelist(const std::string& sha256_hex);
bool IsWL(const std::string& name);
