#pragma once

#include "SecureCoreTypes.h"
#include <string>
#include <mutex> 
namespace SecureCore {

    /**
     * @brief Base interface for all protection modules
     *
     * All protection modules must implement this interface to ensure
     * consistent initialization, execution, and shutdown behavior.
     */
    class IProtectionModule {
    public:
        virtual ~IProtectionModule() = default;

        /**
         * @brief Initialize the protection module
         * @return ResultCode::Success if successful, error code otherwise
         */
        virtual ResultCode Initialize() = 0;

        /**
         * @brief Start protection monitoring
         * @return ResultCode::Success if successful, error code otherwise
         */
        virtual ResultCode Start() = 0;

        /**
         * @brief Stop protection monitoring
         * @return ResultCode::Success if successful, error code otherwise
         */
        virtual ResultCode Stop() = 0;

        /**
         * @brief Shutdown the protection module
         * @return ResultCode::Success if successful, error code otherwise
         */
        virtual ResultCode Shutdown() = 0;

        /**
         * @brief Get the module name
         * @return Module name as string
         */
        virtual std::string GetModuleName() const = 0;

        /**
         * @brief Check if the module is active
         * @return true if active, false otherwise
         */
        virtual bool IsActive() const = 0;

        /**
         * @brief Set threat callback
         * @param callback Function to call when a threat is detected
         */
        virtual void SetThreatCallback(ThreatCallback callback) = 0;

        /**
         * @brief Get module statistics
         * @return Statistics as JSON string
         */
        virtual std::string GetStatistics() const = 0;
    };

    /**
     * @brief Base class for protection modules with common functionality
     */
    class ProtectionModuleBase : public IProtectionModule {
    public:
        ProtectionModuleBase(const std::string& moduleName);
        virtual ~ProtectionModuleBase() = default;

        // IProtectionModule interface
        std::string GetModuleName() const override;
        bool IsActive() const override;
        void SetThreatCallback(ThreatCallback callback) override;
        std::string GetStatistics() const override;
        //typedef void(__stdcall* ThreatCallback)(ThreatEvent);
    protected:
        /**
         * @brief Report a threat event
         * @param event Threat event to report
         */
        void ReportThreat(const ThreatEvent& event);

        /**
         * @brief Get the current protection level
         * @return Current protection level
         */
        ProtectionLevel GetProtectionLevel() const;

    protected:
        std::string m_moduleName;
        std::atomic<bool> m_active;
        ThreatCallback m_threatCallback;
        std::mutex m_callbackMutex;

        // Statistics
        uint64_t m_threatsDetected;
        uint64_t m_scansPerformed;
    };

} // namespace SecureCore