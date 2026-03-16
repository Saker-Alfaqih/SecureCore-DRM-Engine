#pragma once

#include "../../Common/IProtectionModule.h"
#include "../../Common/SecureCoreTypes.h"
#include <windows.h>
#include <memory>
#include <thread>
#include <atomic>
#include <mutex>

namespace SecureCore {

/**
 * @brief Screen affinity protection using Windows Display API
 * 
 * This module prevents screen capture by setting window affinity flags
 * that exclude the window from screen capture operations.
 */
class ScreenAffinityProtection : public ProtectionModuleBase {
public:
    ScreenAffinityProtection();
    virtual ~ScreenAffinityProtection();
    
    // IProtectionModule interface
    ResultCode Initialize() override;
    ResultCode Start() override;
    ResultCode Stop() override;
    ResultCode Shutdown() override;
    
    /**
     * @brief Set the target window to protect
     * @param hwnd Window handle to protect
     */
    void SetTargetWindow(HWND hwnd);
    
    /**
     * @brief Apply affinity protection immediately
     * @return ResultCode::Success if successful, error code otherwise
     */
    ResultCode ApplyAffinity();
    
    /**
     * @brief Check if affinity is currently active
     * @return true if affinity is active, false otherwise
     */
    bool IsAffinityActive() const;
    
    /**
     * @brief Set the reapplication interval
     * @param intervalMs Interval in milliseconds
     */
    void SetReapplyInterval(uint32_t intervalMs);
    
private:
    /**
     * @brief Background thread to periodically reapply affinity
     */
    void MonitoringThread();
    
    /**
     * @brief Detect if affinity has been removed
     * @return true if affinity was removed, false otherwise
     */
    bool DetectAffinityRemoval();
    
    /**
     * @brief Get window handle from foreground window if not set
     * @return Window handle
     */
    HWND GetTargetWindow();
    
private:
    HWND m_targetWindow;
    std::thread m_monitorThread;
    std::atomic<bool> m_running;
    
    uint32_t m_reapplyIntervalMs;
    std::mutex m_windowMutex;
    
    bool m_affinityApplied;
    std::chrono::system_clock::time_point m_lastAffinityTime;
};

} // namespace SecureCore