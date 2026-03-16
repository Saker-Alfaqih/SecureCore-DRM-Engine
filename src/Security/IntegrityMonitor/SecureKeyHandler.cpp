#include "SecureKeyHandler.h"
#include "MemoryProtectionLayer.h"
#include "../../Common/SecureCoreConfig.h"
#include <dpapi.h>
#include <bcrypt.h>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib") // لـ DPAPI

namespace SecureCore {

    SecureKeyHandler::SecureKeyHandler()
        : ProtectionModuleBase("SecureKeyHandler") {
    }

    SecureKeyHandler::~SecureKeyHandler() {
    }

    ResultCode SecureKeyHandler::Initialize() {
        return ResultCode::Success;
    }

    ResultCode SecureKeyHandler::Start() {
        m_active.store(true);
        return ResultCode::Success;
    }

    ResultCode SecureKeyHandler::Stop() {
        m_active.store(false);
        return ResultCode::Success;
    }

    ResultCode SecureKeyHandler::Shutdown() {
        return ResultCode::Success;
    }

    // 🛡️ الأداة 1: تشفير المفتاح في الـ RAM باستخدام DPAPI الخاص بويندوز
    std::vector<uint8_t> SecureKeyHandler::EncryptKey(const std::vector<uint8_t>& key) {
        if (key.empty()) return {};

        DATA_BLOB dataIn;
        dataIn.pbData = const_cast<BYTE*>(key.data());
        dataIn.cbData = static_cast<DWORD>(key.size());

        DATA_BLOB dataOut;
        if (!CryptProtectData(&dataIn, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &dataOut)) {
            return {};
        }

        std::vector<uint8_t> encryptedKey(dataOut.pbData, dataOut.pbData + dataOut.cbData);
        LocalFree(dataOut.pbData);

        return encryptedKey;
    }

    // 🛡️ الأداة 2: فك التشفير اللحظي في الـ RAM
    std::vector<uint8_t> SecureKeyHandler::DecryptKey(const std::vector<uint8_t>& encryptedKey) {
        if (encryptedKey.empty()) return {};

        DATA_BLOB dataIn;
        dataIn.pbData = const_cast<BYTE*>(encryptedKey.data());
        dataIn.cbData = static_cast<DWORD>(encryptedKey.size());

        DATA_BLOB dataOut;
        if (!CryptUnprotectData(&dataIn, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &dataOut)) {
            return {};
        }

        std::vector<uint8_t> decryptedKey(dataOut.pbData, dataOut.pbData + dataOut.cbData);
        LocalFree(dataOut.pbData);

        return decryptedKey;
    }

    // 🛡️ الأداة 3: مولد أرقام عشوائية آمن جداً (يستخدم كدعم إضافي للـ CryptoWrapper)
    std::vector<uint8_t> SecureKeyHandler::GenerateRandomBytes(size_t size) {
        std::vector<uint8_t> bytes(size);

        BCRYPT_ALG_HANDLE hAlgorithm;
        NTSTATUS status = BCryptOpenAlgorithmProvider(&hAlgorithm, BCRYPT_RNG_ALGORITHM, nullptr, 0);

        if (BCRYPT_SUCCESS(status)) {
            status = BCryptGenRandom(hAlgorithm, bytes.data(), static_cast<ULONG>(size), 0);
            BCryptCloseAlgorithmProvider(hAlgorithm, 0);
            if (BCRYPT_SUCCESS(status)) {
                return bytes;
            }
        }
        // في حال فشل BCrypt نعود بمصفوفة فارغة لضمان عدم استخدام عشوائية ضعيفة
        return std::vector<uint8_t>();
    }


} // namespace SecureCore