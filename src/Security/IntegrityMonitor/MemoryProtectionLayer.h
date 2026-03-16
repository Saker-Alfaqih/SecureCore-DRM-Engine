#pragma once

#include "../../Common/IProtectionModule.h"
#include "../../Common/SecureCoreTypes.h"
#include <windows.h>
#include <vector>
#include <unordered_map>
#include <memory>

namespace SecureCore {

/**
 * @brief Memory protection for sensitive data regions
 * 
 * This module protects sensitive memory regions by controlling
 * access permissions and encrypting sensitive variables.
 */
class MemoryProtectionLayer : public ProtectionModuleBase {
public:
    MemoryProtectionLayer();
    virtual ~MemoryProtectionLayer();
    
    // IProtectionModule interface
    ResultCode Initialize() override;
    ResultCode Start() override;
    ResultCode Stop() override;
    ResultCode Shutdown() override;
 
 
    /**
     * @brief Securely zero memory
     * @param data Data to zero
     * @param size Size of data
     */
    static void SecureZeroMemory(void* data, size_t size);
    
    /**
     * @brief Lock memory in RAM (prevent paging)
     * @param address Address to lock
     * @param size Size to lock
     * @return ResultCode::Success if successful, error code otherwise
     */
    ResultCode LockMemory(void* address, size_t size);
    
    /**
     * @brief Unlock memory
     * @param address Address to unlock
     * @param size Size to unlock
     * @return ResultCode::Success if successful, error code otherwise
     */
    ResultCode UnlockMemory(void* address, size_t size);
    

private:
    // Track protected memory regions
    struct ProtectedRegion {
        void* address;
        size_t size;
        DWORD originalProtect;
        bool isEncrypted;
        bool isLocked;
    };
    
    std::unordered_map<void*, ProtectedRegion> m_protectedRegions;
    mutable std::mutex m_mutex;
    
    // Encryption key for memory protection
    std::vector<uint8_t> m_encryptionKey;
};

} // namespace SecureCore