#pragma once

#include "../../Common/IProtectionModule.h"
#include "../../Common/SecureCoreTypes.h"
#include <windows.h>
#include <vector>
#include <unordered_map>

namespace SecureCore {

/**
 * @brief Module inspection and validation engine
 * 
 * This module inspects loaded DLLs in suspicious processes
 * to detect capture-related libraries.
 */
class ModuleInspector : public ProtectionModuleBase {
public:
    ModuleInspector();
    virtual ~ModuleInspector();
    
    // IProtectionModule interface
    ResultCode Initialize() override;
    ResultCode Start() override;
    ResultCode Stop() override;
    ResultCode Shutdown() override;
    
    /**
     * @brief Inspect modules loaded in a process
     * @param pid Process ID to inspect
     * @return Vector of module information
     */
    std::vector<ModuleInfo> InspectProcess(DWORD pid);
    
    /**
     * @brief Check if a module is suspicious
     * @param moduleInfo Module information to check
     * @return Threat level if suspicious, ThreatLevel::Low otherwise
     */
    ThreatLevel IsSuspiciousModule(const ModuleInfo& moduleInfo) const;
    
    /**
     * @brief Validate Microsoft signature
     * @param moduleInfo Module information
     * @return true if properly signed by Microsoft, false otherwise
     */
    bool ValidateMicrosoftSignature(const ModuleInfo& moduleInfo) const;
    
    /**
     * @brief Get list of suspicious module names
     * @return Vector of module names
     */
    static std::vector<std::wstring> GetSuspiciousModules();
    
    /**
     * @brief Get list of capture-related module names
     * @return Vector of module names
     */
    static std::vector<std::wstring> GetCaptureModules();
    
private:
    /**
     * @brief Enumerate modules loaded in a process
     * @param pid Process ID
     * @return Vector of module handles and information
     */
    std::vector<HMODULE> EnumerateModules(DWORD pid);
    
    /**
     * @brief Get detailed information for a module
     * @param hModule Module handle
     * @param pid Process ID
     * @return ModuleInfo structure
     */
    ModuleInfo GetModuleInfo(HMODULE hModule, DWORD pid);
    
    /**
     * @brief Check if module is a graphics DLL
     * @param moduleName Module name
     * @return true if graphics DLL, false otherwise
     */
    bool IsGraphicsDLL(const std::wstring& moduleName) const;
    
    /**
     * @brief Check if module is in system directory
     * @param modulePath Module path
     * @return true if in system directory, false otherwise
     */
    bool IsSystemModule(const std::wstring& modulePath) const;
    
private:
    mutable std::mutex m_mutex;
    std::vector<std::wstring> m_suspiciousModules;
    std::vector<std::wstring> m_captureModules;
    std::unordered_map<DWORD, std::vector<ModuleInfo>> m_moduleCache;
};

} // namespace SecureCore