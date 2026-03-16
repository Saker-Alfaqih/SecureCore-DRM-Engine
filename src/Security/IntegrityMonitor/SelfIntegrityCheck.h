#pragma once

#include "../../Common/IProtectionModule.h"
#include "../../Common/SecureCoreTypes.h"
#include <windows.h>
#include <vector>
#include <memory>
#include <thread>
#include <atomic>

namespace SecureCore {

/**
 * @brief Verifies the integrity of the SecureCore module itself
 * 
 * This module computes and validates the hash of the SecureCore
 * binary and PE header to detect tampering.
 */
class SelfIntegrityCheck : public ProtectionModuleBase {
public:
    SelfIntegrityCheck();
    virtual ~SelfIntegrityCheck();
    
    // IProtectionModule interface
    ResultCode Initialize() override;
    ResultCode Start() override;
    ResultCode Stop() override;
    ResultCode Shutdown() override;
    
    /**
     * @brief Perform integrity check
     * @return true if integrity is valid, false if tampered
     */
    bool CheckIntegrity();
    
    /**
     * @brief Force immediate integrity check
     */
    void ForceCheck();

    /**
   * @brief Validate PE header
   * @return true if valid, false otherwise
   */
    bool ValidatePEHeader();
    
private:
    /**
     * @brief Background monitoring thread
     */
    void MonitoringThread();
    
    /**
     * @brief Compute hash of module
     * @return SHA256 hash
     */
    std::string ComputeModuleHash();
    
  
    
    /**
     * @brief Validate section checksums
     * @return true if valid, false otherwise
     */
    bool ValidateSectionChecksums();
    
    /**
     * @brief Get module file path
     * @return Path to module
     */
    std::wstring GetModulePath();
    
    /**
     * @brief Compare hash with stored baseline
     * @param currentHash Current hash to compare
     * @return true if matches, false otherwise
     */
    bool CompareHashWithBaseline(const std::string& currentHash);
    
private:
    std::thread m_monitorThread;
    std::atomic<bool> m_running;
    
    uint32_t m_checkIntervalMs;
    std::string m_baselineHash;
    std::wstring m_modulePath;
    
    bool m_integrityValid;
    uint64_t m_violationCount;
};

} // namespace SecureCore