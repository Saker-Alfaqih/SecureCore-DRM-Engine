#pragma once
#ifdef SECURECORE_EXPORTS
#define SECURECORE_API __declspec(dllexport)
#else
#define SECURECORE_API __declspec(dllimport)
#endif
#include <windows.h>
#include <string>
#include <vector>
#include <memory>
#include <functional>
#include <cstdint>
#include <chrono>
#include <unordered_map>


namespace SecureCore {

    // Version information
    constexpr const char* SECURECORE_VERSION = "1.0.0";
    constexpr uint32_t SECURECORE_BUILD = 20240101;
    const std::string APP_SALT = "My$ecure$alt#V1_2026"; // الملح الخاص بالبصمة
    const int AES_KEY_SIZE = 256; // 

    // إعدادات الملفات
    const std::string DB_FILENAME = "SecureStore.db"; // 

    // 5. هيكل الرخصة (تم تعديل الاسم من License إلى LicenseInfo ليتطابق مع باقي المشروع)
    struct LicenseInfo {
        std::string contentId;      // معرف المحتوى
        std::string encryptedKey;   // مفتاح المحتوى (مشفر)

    };

 
    // Protection levels
    enum class ProtectionLevel : uint8_t {
        None = 0,
        Commercial = 1,      // Level 1 - Basic protection
        Enterprise = 2,      // Level 2 - DRM protection
        Hardened = 3         // Level 3 - Maximum protection
    };

    // Threat risk levels
    enum class ThreatLevel : uint8_t {
        Low = 0,
        Medium = 1,
        High = 2,
        Critical = 3
    };

    // Threat categories
    enum class ThreatCategory : uint8_t {
        Unknown = 0,
        ScreenRecording,
        APIHooking,
        DLLInjection,
        Debugging,
        GPUCapture,
        MemoryTampering,
        SystemTampering,
        ProcessDuplication
    };

    // System status
    enum class SystemStatus : uint8_t {
        Healthy = 0,
        Warning = 1,
        Compromised = 2,
        Error = 3
    };

    // Action types on threat detection
    enum class ThreatResponse : uint8_t {
        LogOnly = 0,
        WarnUser = 1,
        SuspendRendering = 2,
        StopRendering = 3,
        TerminateProcess = 4,
        BlackFrame = 5,
        MuteAudio = 6,
        WipeKeys = 7,
        BlockRestart = 8
    };

    // Process information structure
    struct ProcessInfo {
        DWORD pid;
        std::wstring name;
        std::wstring path;
        std::string sha256Hash;
        std::string companyName;
        std::string signatureStatus;
        std::chrono::system_clock::time_point detectionTime;
    };

    // Window information structure
    struct WindowInfo {
        HWND hwnd;
        DWORD pid;
        std::wstring className;
        std::wstring title;
        bool isVisible;
        RECT rect;
    };

    // Module information structure
    struct ModuleInfo {
        HMODULE handle;
        std::wstring name;
        std::wstring path;
        std::string sha256Hash;
        std::string signatureStatus;
        SIZE_T size;
        bool isMicrosoftSigned;
    };

    // Threat detection event
    struct ThreatEvent {
        ThreatLevel level;
        ThreatCategory category;
        char description[256];     // مصفوفة ثابتة بدلاً من std::string
        char targetProcess[256];   // مصفوفة ثابتة
        uint32_t targetPid;
        std::chrono::system_clock::time_point timestamp;
        char additionalInfo[256];  // مصفوفة ثابتة
    };
    // IAT entry information
    struct IATEntry {
        std::string functionName;
        uintptr_t originalAddress;
        uintptr_t currentAddress;
        bool isHooked;
        std::string hookType;
    };

    // Configuration structure
    struct SecureCoreConfig {
        ProtectionLevel level = ProtectionLevel::Commercial;
        bool enableLogging = true;
        bool enableTelemetry = false;
        bool enableAutoResponse = true;

        // Level 1 settings
        uint32_t affinityReapplyIntervalMs = 5000;

        // Level 2 settings
        uint32_t moduleScanIntervalMs = 10000;
        uint32_t integrityCheckIntervalMs = 30000;
        bool enableAntiDebug = true;
        bool enableMemoryProtection = true;



        // Response settings
        ThreatResponse lowRiskResponse = ThreatResponse::LogOnly;
        ThreatResponse mediumRiskResponse = ThreatResponse::WarnUser;
        ThreatResponse highRiskResponse = ThreatResponse::SuspendRendering;
        ThreatResponse criticalRiskResponse = ThreatResponse::TerminateProcess;

        // Logging settings
        std::wstring logFilePath = L"SecureCore.log";
        uint32_t maxLogFileSizeMB = 10;
        uint32_t logRetentionDays = 7;
    };

    // Statistics structure
    struct SecureCoreStats {
        uint64_t threatsDetected = 0;
        uint64_t threatsBlocked = 0;
        uint64_t scansPerformed = 0;
        uint64_t integrityChecks = 0;
        uint64_t renderingSuspensions = 0;
        std::chrono::system_clock::time_point startTime;
    };

    // Callback function types
    using ThreatCallback = std::function<void(const ThreatEvent&)>;
    using StatusCallback = std::function<void(SystemStatus, const std::string&)>;
    using LogCallback = std::function<void(const std::string&, const std::string&)>;

    //typedef void(__stdcall* ThreatCallback)(ThreatEvent);


    // Result codes
    enum class ResultCode : int32_t {
        Success = 0,
        Failure = -1,
        AccessDenied = -2,
        NotInitialized = -3,
        AlreadyInitialized = -4,
        InvalidParameter = -5,
        NotImplemented = -6,
        SystemError = -7,
        ThreatDetected = -8
    };


    enum class SC_Result {
        SUCCESS = 0,
        ERR_UNKNOWN = 1,
        ERR_INVALID_PARAM = 2,
        ERR_BUFFER_TOO_SMALL = 3,
        ERR_NOT_INITIALIZED = 4,
        ERR_NETWORK = 5,
        ERR_FILE_NOT_FOUND = 6,
        ERR_DB_CORRUPT = 7,
        ERR_CRYPTO_FAIL = 8,
        ERR_INTEGRITY_FAIL = 9,
        ERR_LICENSE_NOT_FOUND = 10,
        ERR_LICENSE_EXPIRED = 11,
        ERR_INVALID_FORMAT = 12
    };

} // namespace SecureCore