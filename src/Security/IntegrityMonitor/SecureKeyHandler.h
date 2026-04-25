#pragma once

#include "../../Common/IProtectionModule.h"
#include "../../Common/SecureCoreTypes.h"
#include <windows.h>
#include <vector>
#include <string>
#include <memory>

namespace SecureCore {

/**
 * @brief Secure key storage and management
 * 
 * This module handles encryption keys securely using Windows DPAPI
 * and hardware-bound encryption when available.
 */
class SecureKeyHandler : public ProtectionModuleBase {
public:
    SecureKeyHandler();
    virtual ~SecureKeyHandler();
    
    // IProtectionModule interface
    ResultCode Initialize() override;
    ResultCode Start() override;
    ResultCode Stop() override;
    ResultCode Shutdown() override;
    
   
    /**
     * @brief Encrypt a key using DPAPI
     * @param key Key to encrypt
     * @return Encrypted key
     */
    std::vector<uint8_t> EncryptKey(const std::vector<uint8_t>& key);
    
    /**
     * @brief Decrypt a key using DPAPI
     * @param encryptedKey Encrypted key
     * @return Decrypted key
     */
    std::vector<uint8_t> DecryptKey(const std::vector<uint8_t>& encryptedKey);
    
    /**
    * @brief Generate random bytes
    * @param size Number of bytes to generate
    * @return Random bytes
    */
    std::vector<uint8_t> GenerateRandomBytes(size_t size);
   


private:
    // Key storage
    std::unordered_map<std::string,
    std::vector<uint8_t>> m_keyStorage;
    std::vector<uint8_t> m_sessionEntropy;
    mutable std::mutex m_mutex;
    
    // Frame encryption key
    std::vector<uint8_t> m_frameKey;
    std::chrono::system_clock::time_point m_frameKeyRotationTime;
    uint32_t m_frameKeyLifetimeMs;
    
    // Key protection
    bool m_useDPAPI;
   
};

} // namespace SecureCore