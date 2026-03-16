#include "SecureCoreConfig.h"
#include <fstream>
#include <sstream>
#include <algorithm>

namespace SecureCore {

    ConfigManager& ConfigManager::GetInstance() {
        static ConfigManager instance;
        return instance;
    }

    ResultCode ConfigManager::Initialize(const SecureCoreConfig& config) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_config = config;

        if (!Validate()) {
            return ResultCode::InvalidParameter;
        }

        return ResultCode::Success;
    }

    ResultCode ConfigManager::LoadFromFile(const std::wstring& filePath) {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::ifstream file(filePath);
        if (!file.is_open()) {

            return ResultCode::Failure;
        }

        std::stringstream buffer;
        buffer << file.rdbuf();
        std::string configData = buffer.str();

        ResultCode result = ParseConfig(configData);
        if (result != ResultCode::Success) {
            return result;
        }

        if (!Validate()) {
            return ResultCode::InvalidParameter;
        }

        return ResultCode::Success;
    }

    ResultCode ConfigManager::SaveToFile(const std::wstring& filePath) const {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::ofstream file(filePath);
        if (!file.is_open()) {
            return ResultCode::Failure;
        }

        std::string configData = SerializeConfig();
        file << configData;
        file.close();

        return ResultCode::Success;
    }

    const SecureCoreConfig& ConfigManager::GetConfig() const {
        return m_config;
    }

    SecureCoreConfig& ConfigManager::GetConfig() {
        return m_config;
    }

    void ConfigManager::SetProtectionLevel(ProtectionLevel level) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_config.level = level;

    }

    void ConfigManager::SetLoggingEnabled(bool enabled) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_config.enableLogging = enabled;
    }

    void ConfigManager::SetTelemetryEnabled(bool enabled) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_config.enableTelemetry = enabled;
    }

    void ConfigManager::SetAutoResponseEnabled(bool enabled) {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_config.enableAutoResponse = enabled;
    }

    void ConfigManager::SetThreatResponse(ThreatLevel level, ThreatResponse response) {
        std::lock_guard<std::mutex> lock(m_mutex);

        switch (level) {
        case ThreatLevel::Low:
            m_config.lowRiskResponse = response;
            break;
        case ThreatLevel::Medium:
            m_config.mediumRiskResponse = response;
            break;
        case ThreatLevel::High:
            m_config.highRiskResponse = response;
            break;
        case ThreatLevel::Critical:
            m_config.criticalRiskResponse = response;
            break;
        }
    }

    ThreatResponse ConfigManager::GetThreatResponse(ThreatLevel level) const {
        switch (level) {
        case ThreatLevel::Low:
            return m_config.lowRiskResponse;
        case ThreatLevel::Medium:
            return m_config.mediumRiskResponse;
        case ThreatLevel::High:
            return m_config.highRiskResponse;
        case ThreatLevel::Critical:
            return m_config.criticalRiskResponse;
        default:
            return ThreatResponse::LogOnly;
        }
    }

    bool ConfigManager::Validate() const {
        if (m_config.level < ProtectionLevel::None || m_config.level > ProtectionLevel::Hardened) {
            return false;
        }

        if (m_config.affinityReapplyIntervalMs == 0 || m_config.affinityReapplyIntervalMs > 60000) {
            return false;
        }

        if (m_config.moduleScanIntervalMs == 0 || m_config.moduleScanIntervalMs > 300000) {
            return false;
        }

        if (m_config.integrityCheckIntervalMs == 0 || m_config.integrityCheckIntervalMs > 300000) {
            return false;
        }

        if (m_config.logFilePath.empty()) {
            return false;
        }

        if (m_config.maxLogFileSizeMB < 1 || m_config.maxLogFileSizeMB > 1000) {
            return false;
        }

        return true;
    }

    void ConfigManager::ResetToDefaults() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_config = SecureCoreConfig();
    }

    ResultCode ConfigManager::ParseConfig(const std::string& configData) {

        std::istringstream stream(configData);
        std::string line;

        while (std::getline(stream, line)) {
            size_t commentPos = line.find('#');
            if (commentPos != std::string::npos) {
                line = line.substr(0, commentPos);
            }

            line.erase(0, line.find_first_not_of(" \t"));
            line.erase(line.find_last_not_of(" \t") + 1);

            if (line.empty()) continue;

            size_t equalPos = line.find('=');
            if (equalPos == std::string::npos) continue;

            std::string key = line.substr(0, equalPos);
            std::string value = line.substr(equalPos + 1);

            key.erase(0, key.find_first_not_of(" \t"));
            key.erase(key.find_last_not_of(" \t") + 1);
            value.erase(0, value.find_first_not_of(" \t"));
            value.erase(value.find_last_not_of(" \t") + 1);

            if (key == "ProtectionLevel") {
                m_config.level = static_cast<ProtectionLevel>(std::stoi(value));
            }
            else if (key == "EnableLogging") {
                m_config.enableLogging = (value == "true" || value == "1");
            }
            else if (key == "EnableTelemetry") {
                m_config.enableTelemetry = (value == "true" || value == "1");
            }
            else if (key == "EnableAutoResponse") {
                m_config.enableAutoResponse = (value == "true" || value == "1");
            }
            else if (key == "AffinityReapplyIntervalMs") {
                m_config.affinityReapplyIntervalMs = std::stoul(value);
            }
            else if (key == "ModuleScanIntervalMs") {
                m_config.moduleScanIntervalMs = std::stoul(value);
            }
            else if (key == "IntegrityCheckIntervalMs") {
                m_config.integrityCheckIntervalMs = std::stoul(value);
            }
            else if (key == "EnableAntiDebug") {
                m_config.enableAntiDebug = (value == "true" || value == "1");
            }
            else if (key == "EnableMemoryProtection") {
                m_config.enableMemoryProtection = (value == "true" || value == "1");
            }
        }

        return ResultCode::Success;
    }

    std::string ConfigManager::SerializeConfig() const {
        std::ostringstream oss;

        oss << "# SecureCore Configuration File\n";
        oss << "# Auto-generated - Do not edit manually\n\n";

        oss << "ProtectionLevel=" << static_cast<int>(m_config.level) << "\n";
        oss << "EnableLogging=" << (m_config.enableLogging ? "true" : "false") << "\n";
        oss << "EnableTelemetry=" << (m_config.enableTelemetry ? "true" : "false") << "\n";
        oss << "EnableAutoResponse=" << (m_config.enableAutoResponse ? "true" : "false") << "\n\n";

        oss << "# Level 1 Settings\n";
        oss << "AffinityReapplyIntervalMs=" << m_config.affinityReapplyIntervalMs << "\n\n";

        oss << "# Level 2 Settings\n";
        oss << "ModuleScanIntervalMs=" << m_config.moduleScanIntervalMs << "\n";
        oss << "IntegrityCheckIntervalMs=" << m_config.integrityCheckIntervalMs << "\n";
        oss << "EnableAntiDebug=" << (m_config.enableAntiDebug ? "true" : "false") << "\n";
        oss << "EnableMemoryProtection=" << (m_config.enableMemoryProtection ? "true" : "false") << "\n\n";


        return oss.str();
    }

} // namespace SecureCore