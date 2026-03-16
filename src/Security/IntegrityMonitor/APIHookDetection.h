#pragma once

#include "../../Common/IProtectionModule.h"
#include "../../Common/SecureCoreTypes.h"
#include <windows.h>
#include <vector>
#include <unordered_map>

namespace SecureCore {

/**
 * @brief Detects inline API hooks
 * 
 * This module inspects the first bytes of sensitive APIs
 * to detect inline hooks and detours patterns.
 */
class APIHookDetection : public ProtectionModuleBase {
public:
    APIHookDetection();
    virtual ~APIHookDetection();
    
    // IProtectionModule interface
    ResultCode Initialize() override;
    ResultCode Start() override;
    ResultCode Stop() override;
    ResultCode Shutdown() override;
    
    /**
     * @brief Scan for inline hooks
     * @return Vector of detected hooks
     */
    std::vector<ThreatEvent> ScanForHooks();
    
    /**
     * @brief Check specific function for hooks
     * @param functionAddress Address of function to check
     * @param functionName Name of function
     * @return true if hooked, false otherwise
     */
    bool IsFunctionHooked(void* functionAddress, const std::string& functionName);
    
    /**
     * @brief Get hook information
     * @param functionAddress Address of function
     * @return Hook type description
     */
    std::string GetHookInfo(void* functionAddress) const;
    
private:
    /**
     * @brief Scan specific module for hooks
     * @param moduleHandle Module to scan
     * @return Vector of detected hooks
     */
    std::vector<ThreatEvent> ScanModule(HMODULE moduleHandle);
    
    /**
     * @brief Check first N bytes for hook patterns
     * @param address Address to check
     * @param bytesToCheck Number of bytes to check
     * @return true if hook pattern detected, false otherwise
     */
    bool HasHookPattern(void* address, size_t bytesToCheck) const;
    
    /**
     * @brief Analyze hook pattern type
     * @param address Address to analyze
     * @param bytes Bytes at address
     * @param count Number of bytes
     * @return Hook type description
     */
    std::string AnalyzeHookPattern(void* address, const BYTE* bytes, size_t count) const;
    
    /**
     * @ Store original function bytes
     */
    struct FunctionSnapshot {
        std::string moduleName;
        std::string functionName;
        std::vector<BYTE> originalBytes;
    };
    
    /**
     * @brief Create snapshot of function bytes
     * @param moduleHandle Module handle
     * @param functionName Function name
     * @return true if successful, false otherwise
     */
    bool CreateFunctionSnapshot(HMODULE moduleHandle, const std::string& functionName);
    
private:
    std::unordered_map<std::string, FunctionSnapshot> m_functionSnapshots;
    mutable std::mutex m_mutex;
};

} // namespace SecureCore