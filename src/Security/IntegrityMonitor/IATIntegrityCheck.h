#pragma once

#include "../../Common/IProtectionModule.h"
#include "../../Common/SecureCoreTypes.h"
#include <windows.h>
#include <vector>
#include <unordered_map>
#include <memory>

namespace SecureCore {

/**
 * @brief Checks Import Address Table integrity
 * 
 * This module inspects IAT entries to detect API hooking
 * by validating function pointers.
 */
class IATIntegrityCheck : public ProtectionModuleBase {
public:
    IATIntegrityCheck();
    virtual ~IATIntegrityCheck();
    
    // IProtectionModule interface
    ResultCode Initialize() override;
    ResultCode Start() override;
    ResultCode Stop() override;
    ResultCode Shutdown() override;
    
    /**
     * @brief Perform IAT integrity check
     * @return Vector of hooked IAT entries
     */
    std::vector<IATEntry> CheckIATIntegrity();
    
    /**
     * @brief Check specific module's IAT
     * @param moduleHandle Module handle to check
     * @return Vector of IAT entries
     */
    std::vector<IATEntry> CheckModuleIAT(HMODULE moduleHandle);
    
    /**
     * @brief Get list of critical APIs to monitor
     * @return Vector of API names
     */
    static std::vector<std::string> GetCriticalAPIs();
    
private:
    /**
     * @brief Get IAT entries for a module
     * @param moduleHandle Module handle
     * @return Vector of IAT entries
     */
    std::vector<IATEntry> GetIATEntries(HMODULE moduleHandle);
    
    /**
     * @brief Get original address for an API
     * @param moduleName DLL name
     * @param functionName Function name
     * @return Original function address
     */
    uintptr_t GetOriginalAddress(const std::string& moduleName, 
                                const std::string& functionName);
    
    /**
     * @brief Check if address is hook trampoline
     * @param address Address to check
     * @return true if hook detected, false otherwise
     */
    bool IsHookTrampoline(uintptr_t address) const;
    
    /**
     * @brief Get hook type description
     * @param address Address to analyze
     * @return Hook type string
     */
    std::string GetHookType(uintptr_t address) const;
    
private:
    // Store original addresses
    std::unordered_map<std::string, uintptr_t> m_originalAddresses;
    
    // Known good module state
    std::unordered_map<std::string, std::vector<IATEntry>> m_cleanIATState;
    
    mutable std::mutex m_mutex;
};

} // namespace SecureCore