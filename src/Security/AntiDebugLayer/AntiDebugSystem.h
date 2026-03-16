#pragma once

#include "../../Common/IProtectionModule.h"
#include "../../Common/SecureCoreTypes.h"
#include <windows.h>
#include <vector>
#include <thread>
#include <atomic>

namespace SecureCore {

/**
 * @brief Anti-debugging protection system
 * 
 * This module implements multiple anti-debugging techniques
 * to detect and prevent debugger attachment.
 */
class AntiDebugSystem : public ProtectionModuleBase {
public:
    AntiDebugSystem();
    virtual ~AntiDebugSystem();
    
    // IProtectionModule interface
    ResultCode Initialize() override;
    ResultCode Start() override;
    ResultCode Stop() override;
    ResultCode Shutdown() override;
    
    /**
     * @brief Perform comprehensive anti-debug check
     * @return true if debugger detected, false otherwise
     */
    bool IsDebuggerPresent();
    
    /**
     * @brief Force immediate check
     */
    void ForceCheck();


    /**
     * @brief Check using CheckRemoteDebuggerPresent
     */
    bool CheckRemoteDebuggerPresent();

    
private:
    /**
     * @brief Background monitoring thread
     */
    void MonitoringThread();
    
    /**
     * @brief Check using IsDebuggerPresent API
     */
    bool CheckIsDebuggerPresent();

    /**
     * @brief Check using NtQueryInformationProcess
     */
    bool CheckNtQueryInformationProcess();
    
    /**
     * @brief Check for timing anomalies
     */
    bool CheckTimingAnomaly();
    
    /**
     * @brief Check for hardware breakpoints
     */
    bool CheckHardwareBreakpoints();
    
    /**
     * @brief Check for debug object
     */
    bool CheckDebugObject();
    
    /**
     * @brief Check for output debug string
     */
    bool CheckOutputDebugString();
    
    /**
     * @brief Check for INT 3 breakpoints
     */
    bool CheckInt3Breakpoints();
    
    /**
     * @brief Check for exception-based debugging
     */
    bool CheckExceptionDebugging();
    
private:
    std::thread m_monitorThread;
    std::atomic<bool> m_running;
    
    uint32_t m_checkIntervalMs;
    uint64_t m_detections;
    
    // Store timing baseline
    /*std::chrono::high_resolution_clock::time_point m_baselineTime;*/
    // استبدل m_baselineTime بهذا:
    uint64_t m_baselineDurationNs; // مدة التنفيذ بالنانوثانية

};

} // namespace SecureCore