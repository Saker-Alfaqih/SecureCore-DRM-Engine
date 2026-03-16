#include "TamperResponseManager.h"
#include "../../Common/SecureCoreConfig.h"
#include <windows.h>
#include <sstream>
#include <cstring> // من أجل strncpy_s

namespace SecureCore {

    TamperResponseManager::TamperResponseManager()
        : ProtectionModuleBase("TamperResponseManager")
        , m_renderingSuspended(false)
        , m_audioMuted(false)
        , m_blackFrameActive(false)
        , m_restartBlocked(false) {

        m_responseCounts[ThreatResponse::LogOnly] = 0;
        m_responseCounts[ThreatResponse::WarnUser] = 0;
        m_responseCounts[ThreatResponse::SuspendRendering] = 0;
        m_responseCounts[ThreatResponse::StopRendering] = 0;
        m_responseCounts[ThreatResponse::TerminateProcess] = 0;
        m_responseCounts[ThreatResponse::BlackFrame] = 0;
        m_responseCounts[ThreatResponse::MuteAudio] = 0;
        m_responseCounts[ThreatResponse::WipeKeys] = 0;
        m_responseCounts[ThreatResponse::BlockRestart] = 0;
    }

    TamperResponseManager::~TamperResponseManager() {
        Shutdown();
    }

    ResultCode TamperResponseManager::Initialize() {

        auto& config = ConfigManager::GetInstance().GetConfig();

     

        return ResultCode::Success;
    }

    ResultCode TamperResponseManager::Start() {
        m_active.store(true);
        return ResultCode::Success;
    }

    ResultCode TamperResponseManager::Stop() {
        m_active.store(false);
        return ResultCode::Success;
    }

    ResultCode TamperResponseManager::Shutdown() {
        Stop();
        return ResultCode::Success;
    }

    ResultCode TamperResponseManager::HandleThreat(const ThreatEvent& event) {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::string descStr(event.description);

        auto& config = ConfigManager::GetInstance().GetConfig();
        ThreatResponse response;
        switch (event.level) {
        case ThreatLevel::High:
        case ThreatLevel::Critical:
            response = ThreatResponse::TerminateProcess;
            break;
        case ThreatLevel::Medium:
            response = ThreatResponse::LogOnly;
            break;
        default:
            response = ThreatResponse::LogOnly;
            break;
        }


        ResultCode result = ExecuteResponse(response, event);

        if (result == ResultCode::Success) {
        }
        else {
        }

        return result;
    }

    void TamperResponseManager::SetRenderingCallbacks(std::function<void()> suspendCallback,
        std::function<void()> resumeCallback,
        std::function<void()> stopCallback) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_suspendRenderingCallback = suspendCallback;
        m_resumeRenderingCallback = resumeCallback;
        m_stopRenderingCallback = stopCallback;

    }

    void TamperResponseManager::SetAudioCallbacks(std::function<void()> muteCallback,
        std::function<void()> unmuteCallback) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_muteAudioCallback = muteCallback;
        m_unmuteAudioCallback = unmuteCallback;

    }

    void TamperResponseManager::SetKeyDestructionCallback(std::function<void()> callback) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_destroyKeysCallback = callback;

    }

    ResultCode TamperResponseManager::ExecuteResponse(ThreatResponse response, const ThreatEvent& event) {
        LogResponse(event, response);

        m_responseHistory.push_back({ event, response });

        if (m_responseHistory.size() > 1000) {
            m_responseHistory.erase(m_responseHistory.begin());
        }

        m_responseCounts[response]++;

        switch (response) {
        case ThreatResponse::LogOnly:
            ExecuteLogOnly(event);
            break;

        case ThreatResponse::WarnUser:
            ExecuteWarnUser(event);
            break;

        case ThreatResponse::SuspendRendering:
            ExecuteSuspendRendering(event);
            break;

        case ThreatResponse::StopRendering:
            ExecuteStopRendering(event);
            break;

        case ThreatResponse::TerminateProcess:
            ExecuteTerminateProcess(event);
            break;

        case ThreatResponse::BlackFrame:
            ExecuteBlackFrame(event);
            break;

        case ThreatResponse::MuteAudio:
            ExecuteMuteAudio(event);
            break;

        case ThreatResponse::WipeKeys:
            ExecuteWipeKeys(event);
            break;

        case ThreatResponse::BlockRestart:
            ExecuteBlockRestart(event);
            break;
        }

        return ResultCode::Success;
    }

    std::vector<std::pair<ThreatEvent, ThreatResponse>> TamperResponseManager::GetResponseHistory() const {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_responseHistory;
    }

    void TamperResponseManager::ClearHistory() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_responseHistory.clear();
    }

    void TamperResponseManager::ExecuteLogOnly(const ThreatEvent& event) {
    }

    void TamperResponseManager::ExecuteWarnUser(const ThreatEvent& event) {
        std::wstring message = L"SecureCore Threat Warning\n\n";
        message += L"A potential security threat has been detected:\n\n";

        std::string descA(event.description);
        std::wstring descW(descA.begin(), descA.end());
        message += descW;

        message += L"\n\nThreat Level: ";

        switch (event.level) {
        case ThreatLevel::Low:
            message += L"Low";
            break;
        case ThreatLevel::Medium:
            message += L"Medium";
            break;
        case ThreatLevel::High:
            message += L"High";
            break;
        case ThreatLevel::Critical:
            message += L"Critical";
            break;
        }

        message += L"\n\nProcess: ";

        std::string procA(event.targetProcess);
        std::wstring procW(procA.begin(), procA.end());
        message += procW;

        MessageBoxW(nullptr, message.c_str(), L"SecureCore Warning",
            MB_OK | MB_ICONWARNING);

    }
    void TamperResponseManager::ExecuteSuspendRendering(const ThreatEvent& event) {
        if (m_suspendRenderingCallback) {
            m_suspendRenderingCallback();
            m_renderingSuspended = true;
        }
        else {
        }
    }

    void TamperResponseManager::ExecuteStopRendering(const ThreatEvent& event) {
        if (m_stopRenderingCallback) {
            m_stopRenderingCallback();
            m_renderingSuspended = true;
        }
        else {
        }
    }



    void TamperResponseManager::ExecuteTerminateProcess(const ThreatEvent& event) {
        std::string descStr(event.description);

        ExecuteStopRendering(event);
        ExecuteWipeKeys(event);


        ExitProcess(1);

        TerminateProcess(GetCurrentProcess(), 1);
    }

    void TamperResponseManager::ExecuteBlackFrame(const ThreatEvent& event) {

        ExecuteSuspendRendering(event);
    }

    void TamperResponseManager::ExecuteMuteAudio(const ThreatEvent& event) {
        if (m_muteAudioCallback) {
            m_muteAudioCallback();
            m_audioMuted = true;
        }
        else {
        }
    }

    void TamperResponseManager::ExecuteWipeKeys(const ThreatEvent& event) {
        if (m_destroyKeysCallback) {
            m_destroyKeysCallback();
        }
        else {
        }
    }

    void TamperResponseManager::ExecuteBlockRestart(const ThreatEvent& event) {
        m_restartBlocked = true;


        HKEY hKey;
        if (RegCreateKeyExW(HKEY_CURRENT_USER,
            L"Software\\SecureCore\\BlockRestart",
            0, nullptr, REG_OPTION_NON_VOLATILE,
            KEY_WRITE, nullptr, &hKey, nullptr) == ERROR_SUCCESS) {

            DWORD blockValue = 1;
            RegSetValueExW(hKey, L"Blocked", 0, REG_DWORD,
                reinterpret_cast<const BYTE*>(&blockValue), sizeof(blockValue));

            RegCloseKey(hKey);

        }
    }

    void TamperResponseManager::LogResponse(const ThreatEvent& event, ThreatResponse response) {
        std::ostringstream oss;

        oss << "Response executed: ";

        switch (response) {
        case ThreatResponse::LogOnly:
            oss << "Log Only";
            break;
        case ThreatResponse::WarnUser:
            oss << "Warn User";
            break;
        case ThreatResponse::SuspendRendering:
            oss << "Suspend Rendering";
            break;
        case ThreatResponse::StopRendering:
            oss << "Stop Rendering";
            break;
        case ThreatResponse::TerminateProcess:
            oss << "Terminate Process";
            break;
        case ThreatResponse::BlackFrame:
            oss << "Black Frame";
            break;
        case ThreatResponse::MuteAudio:
            oss << "Mute Audio";
            break;
        case ThreatResponse::WipeKeys:
            oss << "Wipe Keys";
            break;
        case ThreatResponse::BlockRestart:
            oss << "Block Restart";
            break;
        }

        oss << " for threat: " << event.description;

    }

} // namespace SecureCore