
#pragma once

// التضمينات الأساسية
#include "../Common/SecureCoreTypes.h"
#include "../Common/IProtectionModule.h"
#include "../Common/SecureCoreConfig.h"

// مكتبات قياسية
#include <memory>
#include <vector>
#include <mutex>
#include <string>
#include <functional>

// تعريف ماكرو التصدير لضمان عمل الـ DLL بشكل صحيح
#ifdef SECURECORE_EXPORTS
#define SECURECORE_API __declspec(dllexport)
#else
#define SECURECORE_API __declspec(dllimport)
#endif

// =========================================================
// Forward Declarations (لتقليل التبعيات وتسريع التجميع)
// =========================================================
struct SecureFileContext; // هيكل التشفير

namespace SecureCore {
    // وحدات الحماية
    class ScreenAffinityProtection;
    class ProcessEnumerator;
    class WindowEnumerator;
    class ModuleInspector;
    class ThreatClassifier;
    class TamperResponseManager;
    class AntiDLLInjectionMonitor;
    class IATIntegrityCheck;
    class APIHookDetection;
    class AntiDebugSystem;
    class SelfIntegrityCheck;
    class MemoryProtectionLayer;
    class SecureKeyHandler;
    class VmEnvironmentDetector;
    class TimeIntegrityGuard;

    /**
     * @brief المحرك الموحد: ينسق جميع وحدات الحماية وعمليات فك التشفير
     */
    class SECURECORE_API SecureCoreEngine {
    public:
        // الحصول على النسخة الوحيدة (Singleton)
        static SecureCoreEngine& GetInstance();

        // منع النسخ والنقل
        SecureCoreEngine(const SecureCoreEngine&) = delete;
        SecureCoreEngine& operator=(const SecureCoreEngine&) = delete;

        // =====================================================
        // 1. دوال التحكم بدورة الحياة والحماية (Protection Lifecycle)
        // =====================================================
        ResultCode Initialize(const SecureCoreConfig& config);
        ResultCode InitializeFromFile(const std::wstring& configFilePath);
        ResultCode ActivateGlobalSecurity();
        ResultCode ProtectContentWindow(HWND hwnd);
        ResultCode UnprotectContentWindow();
        ResultCode Start();
        ResultCode Stop();
        void Shutdown(); // تم دمج الـ Shutdown للمحركين هنا

        // =====================================================
        // 2. دوال التشفير وقاعدة البيانات (Crypto & DB Lifecycle)
        // =====================================================
        SC_Result InitSystem();
        int GetHardwareID(char* buffer, int size);

        // =====================================================
        // 3. دوال الملفات وفك التشفير (File I/O)
        // =====================================================
        void* File_Open(const wchar_t* path, uint8_t* keyToken, int tokenSize, uint8_t* iv, uint64_t offset, uint64_t len);
        int File_Read(void* opaque, uint8_t* buf, unsigned int len);
        int File_Seek(void* opaque, uint64_t offset);
        void File_Close(void* opaque);

        // =====================================================
        // 4. دوال الميتاداتا
        // =====================================================
        void* HeaderCrypto_Init(uint8_t* keyToken, int tokenSize);
        bool HeaderCrypto_Process(void* ctxPtr, uint8_t* data, int length, uint8_t* iv, long long offset);
        void HeaderCrypto_Close(void* opaque);

        // =====================================================
        // 5. دوال الرخص (Licenses)
        // =====================================================
        SC_Result ImportLicense(const std::string& contentId, const std::string& rawKeyHex);
        SC_Result GetDecryptedKey(const std::string& contentId, std::string& outRawKeyHex);
        int GetDecryptedKeyToBuffer(const char* contentId, uint8_t* outKeyBuffer, int size, int* outTokenSize);
        SC_Result ClearLicenseKey();

        // =====================================================
        // 6. دوال العلامة المائية والأمان
        // =====================================================
        void Set_Watermark_Config(void* opaque, int vidW, int vidH, int wmW, int wmH, uint8_t* pixelData, int mode);
        void Apply_Watermark(void* opaque, uint8_t* frameBuffer, int stride);
       

        // =====================================================
        // 7. دوال محرك PDF
        // =====================================================
        void PDF_Init();
        void PDF_Shutdown();
        int GetPageCount(void* fileCtx, unsigned long fileLength);
        bool GetPageSize(void* fileCtx, unsigned long fileLength, int pageIndex, double* width, double* height);
        bool RenderPDFPage_Secure(void* fileCtx, int pageIndex, int width, int height, void* outBuffer, const wchar_t* watermark);

        // =====================================================
        // 8. الوظائف التشغيلية وإدارة التنبيهات
        // =====================================================
        void SetTargetWindow(HWND hwnd);
        void HandleThreat(const ThreatEvent& event);
        SystemStatus GetSystemStatus() const;
        std::string GetStatistics() const; // ترجع JSON
        std::vector<ThreatEvent> ForceScan();

        void RegisterThreatCallback(ThreatCallback callback);
        void RegisterStatusCallback(StatusCallback callback);

        const SecureCoreConfig& GetConfig() const;
        ResultCode UpdateConfiguration(const SecureCoreConfig& config);

        // Level 2 Modules Accessors
        AntiDebugSystem* GetAntiDebugSystem() const { return m_antiDebugSystem.get(); }
        SelfIntegrityCheck* GetSelfIntegrityCheck() const { return m_selfIntegrityCheck.get(); }

        static void __stdcall RouteThreatEvent(ThreatEvent event);

    private:
        // البناء خاص (Singleton)
        SecureCoreEngine();
        ~SecureCoreEngine();

        void InitializeModules();
        void ConnectCallbacks();

    private:
        // أقفال الخيوط (Mutexes)
        mutable std::mutex m_mutex;        // للعمليات الرئيسية
        mutable std::mutex m_callbackMutex; // للتنبيهات

        // حالة النظام (مدمجة)
        bool m_initialized;      // حالة تهيئة الحماية
        bool m_dbInitialized;    // حالة تهيئة قاعدة البيانات والتشفير
        bool m_running;          // حالة عمل الحماية
        SystemStatus m_status;
        SecureCoreStats m_stats;

        // الكولباك (Callbacks)
        ThreatCallback m_threatCallback;
        StatusCallback m_statusCallback;

        // =====================================================
        // مؤشرات الموديولات (Smart Pointers)
        // =====================================================
        // Modules - Level 1 (Commercial)
        std::unique_ptr<ScreenAffinityProtection> m_screenAffinityProtection;
        std::unique_ptr<ProcessEnumerator> m_processEnumerator;
        std::unique_ptr<WindowEnumerator> m_windowEnumerator;
        std::unique_ptr<ModuleInspector> m_moduleInspector;
        std::unique_ptr<ThreatClassifier> m_threatClassifier;
        std::unique_ptr<TamperResponseManager> m_tamperResponseManager;
        std::unique_ptr<TimeIntegrityGuard> m_timeGuard;

        // Modules - Level 2 (Enterprise DRM)
        std::unique_ptr<IATIntegrityCheck> m_iatIntegrityCheck;
        std::unique_ptr<APIHookDetection> m_apiHookDetection;
        std::unique_ptr<AntiDebugSystem> m_antiDebugSystem;
        std::unique_ptr<SelfIntegrityCheck> m_selfIntegrityCheck;
        std::unique_ptr<MemoryProtectionLayer> m_memoryProtectionLayer;
        std::unique_ptr<SecureKeyHandler> m_secureKeyHandler;
        std::shared_ptr<VmEnvironmentDetector> m_vmDetector;
    };

} // namespace SecureCore