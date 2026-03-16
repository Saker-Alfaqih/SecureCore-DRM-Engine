#pragma once

#include "../../Common/IProtectionModule.h"
#include "../../Common/SecureCoreTypes.h"
#include <windows.h>
#include <tlhelp32.h>
#include <vector>
#include <memory>
#include <unordered_set>

namespace SecureCore {

/**
 * @brief Process enumeration and threat detection engine
 * 
 * This module enumerates running processes and identifies potentially
 * malicious screen recording or capture software.
 */
class ProcessEnumerator : public ProtectionModuleBase {
public:
    ProcessEnumerator();
    virtual ~ProcessEnumerator();
    
    // IProtectionModule interface
    ResultCode Initialize() override;
    ResultCode Start() override;
    ResultCode Stop() override;
    ResultCode Shutdown() override;
    

    std::wstring GetOriginalFilename(const std::wstring& filePath);
    bool CheckMaliciousMutexes();
    /**
     * @brief Perform a single process scan
     * @return Vector of detected processes
     */
    std::vector<ProcessInfo> ScanProcesses();
    
    /**
     * @brief Check if a process is known recording software
     * @param processInfo Process information to check
     * @return Threat level if recording software, ThreatLevel::Low otherwise
     */
    ThreatLevel IsRecordingSoftware(const ProcessInfo& processInfo) const;
    
    /**
     * @brief Get list of known recording process names
     * @return Vector of process names
     */
    static std::vector<std::wstring> GetKnownRecordingProcesses();
    
    /**
     * @brief Get list of known suspicious process names
     * @return Vector of process names
     */
    static std::vector<std::wstring> GetSuspiciousProcesses();
    
private:
    /**
     * @brief Get process list using Windows API
     * @return Vector of process IDs
     */
    std::vector<DWORD> GetProcessList();
    
    /**
     * @brief Get detailed information for a process
     * @param pid Process ID
     * @return ProcessInfo structure
     */
    ProcessInfo GetProcessInfo(DWORD pid);
    
    /**
     * @brief Compute SHA256 hash of executable
     * @param filePath Path to executable
     * @return SHA256 hash as hex string
     */
    std::string ComputeSHA256(const std::wstring& filePath);
    
    /**
     * @brief Get process signature information
     * @param filePath Path to executable
     * @return Signature status string
     */
    std::string GetSignatureStatus(const std::wstring& filePath);
    
    /**
     * @brief Get company name from executable
     * @param filePath Path to executable
     * @return Company name
     */
    std::string GetCompanyName(const std::wstring& filePath);
    
    /**
     * @brief Check if process name matches known patterns
     * @param processName Process name to check
     * @return true if matches, false otherwise
     */
    bool MatchesKnownPattern(const std::wstring& processName) const;

    void MonitoringThread();
    
private:
    std::unordered_set<DWORD> m_scannedProcesses;
    mutable std::mutex m_mutex;
    
    // Known recording software signatures (simplified for example)
    std::vector<std::wstring> m_recordingPatterns;
    std::vector<std::wstring> m_suspiciousPatterns;
   
    std::thread m_monitorThread;
    std::atomic<bool> m_running;
    uint32_t m_scanIntervalMs;
};

} // namespace SecureCore