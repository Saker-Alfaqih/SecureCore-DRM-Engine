#pragma once

#include "SecureCoreTypes.h"
#include <memory>
#include <string>
#include <mutex> 

namespace SecureCore {

    class ConfigManager {
    public:
        static ConfigManager& GetInstance();

        // Delete copy and move constructors
        ConfigManager(const ConfigManager&) = delete;
        ConfigManager& operator=(const ConfigManager&) = delete;
        ConfigManager(ConfigManager&&) = delete;
        ConfigManager& operator=(ConfigManager&&) = delete;

        // Initialize configuration
        ResultCode Initialize(const SecureCoreConfig& config);
        ResultCode LoadFromFile(const std::wstring& filePath);
        ResultCode SaveToFile(const std::wstring& filePath) const;

        // Get configuration
        const SecureCoreConfig& GetConfig() const;
        SecureCoreConfig& GetConfig();

        // Update specific settings
        void SetProtectionLevel(ProtectionLevel level);
        void SetLoggingEnabled(bool enabled);
        void SetTelemetryEnabled(bool enabled);
        void SetAutoResponseEnabled(bool enabled);

        // Threat response configuration
        void SetThreatResponse(ThreatLevel level, ThreatResponse response);
        ThreatResponse GetThreatResponse(ThreatLevel level) const;

        // Validate configuration
        bool Validate() const;

        // Reset to defaults
        void ResetToDefaults();

    private:
        ConfigManager() = default;

        // Parse configuration from JSON-like format
        ResultCode ParseConfig(const std::string& configData);
        std::string SerializeConfig() const;

    private:
        SecureCoreConfig m_config;
        mutable std::mutex m_mutex;
    };

} // namespace SecureCore