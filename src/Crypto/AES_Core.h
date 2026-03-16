
#pragma once
#include <windows.h>
#include <bcrypt.h>
#include <vector>
#include <cstdint>

#pragma comment(lib, "bcrypt.lib")

// هيكل السياق لحفظ حالة التشفير (ويندوز)
struct AES_Context {
    BCRYPT_ALG_HANDLE hAlg;
    BCRYPT_KEY_HANDLE hKey;
    std::vector<uint8_t> keyObject;
};

// تعريف الدوال مع إجبار بروتوكول __cdecl
bool __cdecl GenerateRandomBytes_Core(uint8_t* buffer, int size);
AES_Context* __cdecl InitAES_Core(uint8_t* keyRaw);
void __cdecl CleanupAES_Core(AES_Context* ctx);

// لاحظ: الـ IV ضروري جداً هنا
bool __cdecl ProcessChunk_Core(AES_Context* ctx, uint8_t* data, int length, uint8_t* iv, long long fileOffset);