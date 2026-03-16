#pragma once

#include "../../Common/IProtectionModule.h"
#include "../../Common/SecureCoreTypes.h"
#include <functional>
#include <memory>
#include <mutex>
#include <unordered_map>

namespace SecureCore {


class TamperResponseManager : public ProtectionModuleBase {
public:
    TamperResponseManager();
    virtual ~TamperResponseManager();
    
    // IProtectionModule interface
    ResultCode Initialize() override;
    ResultCode Start() override;
    ResultCode Stop() override;
    ResultCode Shutdown() override;
    
    /**
     * @brief Handle a threat event
     * @param event Threat event to handle
     * @return ResultCode::Success if handled, error code otherwise
     */
    ResultCode HandleThreat(const ThreatEvent& event);
    
    /**
     * @brief Set rendering control callback
     * @param suspendCallback Function to call to suspend rendering
     * @param resumeCallback Function to call to resume rendering
     * @param stopCallback Function to call to stop rendering
     */
    void SetRenderingCallbacks(std::function<void()> suspendCallback,
                               std::function<void()> resumeCallback,
                               std::function<void()> stopCallback);
    
    /**
     * @brief Set audio control callback
     * @param muteCallback Function to call to mute audio
     * @param unmuteCallback Function to call to unmute audio
     */
    void SetAudioCallbacks(std::function<void()> muteCallback,
                          std::function<void()> unmuteCallback);
    
    /**
     * @brief Set key destruction callback
     * @param callback Function to call to destroy keys
     */
    void SetKeyDestructionCallback(std::function<void()> callback);
    
    /**
     * @brief Execute a specific response action
     * @param response Response action to execute
     * @param event Related threat event
     * @return ResultCode::Success if successful, error code otherwise
     */
    ResultCode ExecuteResponse(ThreatResponse response, const ThreatEvent& event);
    
    /**
     * @brief Get response history
     * @return Vector of past responses
     */
    std::vector<std::pair<ThreatEvent, ThreatResponse>> GetResponseHistory() const;
    
    /**
     * @brief Clear response history
     */
    void ClearHistory();
    
private:
    /**
     * @brief Execute log-only response
     */
    void ExecuteLogOnly(const ThreatEvent& event);
    
    /**
     * @brief Execute warn user response
     */
    void ExecuteWarnUser(const ThreatEvent& event);
    
    /**
     * @brief Execute suspend rendering response
     */
    void ExecuteSuspendRendering(const ThreatEvent& event);
    
    /**
     * @brief Execute stop rendering response
     */
    void ExecuteStopRendering(const ThreatEvent& event);
    
    /**
     * @brief Execute terminate process response
     */
    void ExecuteTerminateProcess(const ThreatEvent& event);
    
    /**
     * @brief Execute black frame response
     */
    void ExecuteBlackFrame(const ThreatEvent& event);
    
    /**
     * @brief Execute mute audio response
     */
    void ExecuteMuteAudio(const ThreatEvent& event);
    
    /**
     * @brief Execute wipe keys response
     */
    void ExecuteWipeKeys(const ThreatEvent& event);
    
    /**
     * @brief Execute block restart response
     */
    void ExecuteBlockRestart(const ThreatEvent& event);
    
    /**
     * @brief Log response action
     */
    void LogResponse(const ThreatEvent& event, ThreatResponse response);
    
private:
    // Callbacks
    std::function<void()> m_suspendRenderingCallback;
    std::function<void()> m_resumeRenderingCallback;
    std::function<void()> m_stopRenderingCallback;
    std::function<void()> m_muteAudioCallback;
    std::function<void()> m_unmuteAudioCallback;
    std::function<void()> m_destroyKeysCallback;
    
    mutable std::mutex m_mutex;
    
    // Response history
    std::vector<std::pair<ThreatEvent, ThreatResponse>> m_responseHistory;
    
    // State tracking
    bool m_renderingSuspended;
    bool m_audioMuted;
    bool m_blackFrameActive;
    bool m_restartBlocked;
    
    // Statistics
    std::unordered_map<ThreatResponse, uint64_t> m_responseCounts;
};

} // namespace SecureCore