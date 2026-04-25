#include "SecureCoreEngine.h"

// --- تضمينات التشفير وقاعدة البيانات (Crypto & DB) ---
#include "Hardware/HWIDGenerator.h"
#include "Crypto/AES_Core.h"
#include "Security/Watermark/Watermark_Video.h"

#include "Security/Watermark/Watermark_Pdf.h" 
#include "Database/VaultManager.h"
#include "Crypto/CryptoWrapper.h"
#include "fpdfview.h"

// --- تضمينات وحدات الحماية (Protection Modules) ---
#include "../Security/CoreProtectionEngine/ScreenAffinityProtection.h"
#include "../Security/CaptureDetectionEngine/ProcessEnumerator.h"
#include "../Security/CaptureDetectionEngine/WindowEnumerator.h"
#include "../Security/CaptureDetectionEngine/ModuleInspector.h"
#include "../Security/CaptureDetectionEngine/ThreatClassifier.h"
#include "../Security/TamperResponseManager/TamperResponseManager.h"
#include "../Security/IntegrityMonitor/IATIntegrityCheck.h"
#include "../Security/IntegrityMonitor/APIHookDetection.h"
#include "../Security/AntiDebugLayer/AntiDebugSystem.h"
#include "../Security/IntegrityMonitor/SelfIntegrityCheck.h" 
#include "../Security/IntegrityMonitor/MemoryProtectionLayer.h"
#include "../Security/IntegrityMonitor/SecureKeyHandler.h"
#include "../Security/VmEnvironmentDetector/VmEnvironmentDetector.h"
#include "Security/TimeIntegrityGuard.h"

// --- مكتبات النظام و C++ ---
#include <cstring>
#include <sstream>  
#include <iomanip>  
#include <string>   
#include <vector>
#include <thread>
#include <iostream>

namespace SecureCore {

    // =========================================================
    // الهياكل الداخلية للتشفير (Internal Structs)
    // =========================================================

    // 1. تقديم تعريف الهيكل لتجنب أخطاء الكومبايلر (Forward Declaration)
    struct SecurePDFReader;

    struct SecureFileContext {
        FILE* file;
        uint64_t content_start;
        uint64_t content_len;
        AES_Context* aes_ctx;
        uint64_t current_offset;
        uint8_t iv[16];
        WatermarkEngine* wmEngine;

        // 🔥 الترقية المعمارية: الاحتفاظ بالمستند والقارئ في الذاكرة (Stateful)
        FPDF_DOCUMENT pdfDoc;
        SecurePDFReader* pdfReader;
    };

    // =========================================================
    // البناء والهدم (Constructor & Destructor)
    // =========================================================
    SecureCoreEngine& SecureCoreEngine::GetInstance() {
        static SecureCoreEngine instance;
        return instance;
    }

    SecureCoreEngine::SecureCoreEngine()
        : m_initialized(false)
        , m_dbInitialized(false) // تمت إضافة متغير التشفير
        , m_running(false)
        , m_status(SystemStatus::Healthy) {

        m_stats.startTime = std::chrono::system_clock::now();
    }

    SecureCoreEngine::~SecureCoreEngine() {
        Shutdown();
    }

    // =========================================================
    // دمج الإغلاق الشامل (Unified Shutdown)
    // =========================================================
    void SecureCoreEngine::Shutdown() {
        Stop(); // إيقاف خيوط الحماية

        std::lock_guard<std::mutex> lock(m_mutex);

        // 1. تدمير وحدات الحماية بأمان
        try {
            m_screenAffinityProtection.reset();
            m_processEnumerator.reset();
            m_windowEnumerator.reset();
            m_moduleInspector.reset();
            m_threatClassifier.reset();
            m_tamperResponseManager.reset();

            m_iatIntegrityCheck.reset();
            m_apiHookDetection.reset();
            m_antiDebugSystem.reset();
            m_selfIntegrityCheck.reset();
            m_vmDetector.reset();
            m_timeGuard.reset();
            m_memoryProtectionLayer.reset();
            m_secureKeyHandler.reset();
        }
        catch (...) {}

        // 2. إغلاق الخزنة وقاعدة البيانات
        try {
            VaultManager::GetInstance().Shutdown();
        }
        catch (...) {}

        m_initialized = false;
        m_dbInitialized = false;
    }

    // =========================================================
    // دوال تهيئة التشفير (Crypto Init)
    // =========================================================

    SC_Result SecureCoreEngine::InitSystem() {
        if (m_dbInitialized) return SC_Result::SUCCESS;

        // 🛡️ 1. تهيئة دروع الحماية أولاً
        SecureCoreConfig config; // استخدام الإعدادات الافتراضية
        config.level = ProtectionLevel::Enterprise; 
        if (Initialize(config) != ResultCode::Success) {
            return SC_Result::ERR_INTEGRITY_FAIL;
        }

        // 🛡️ 2. تفعيل الرادارات والفحص العنيف (VM, Debugger, Hash)
        if (ActivateGlobalSecurity() != ResultCode::Success) {
            return SC_Result::ERR_INTEGRITY_FAIL;
        }

        // 🛡️ 3. التحقق اللحظي: هل اكتشف المحرك أي مصيبة أثناء الإقلاع؟
        // إذا كان الجهاز وهمياً أو تحت التنقيح، ستتغير هذه الحالة فوراً
        if (m_status == SystemStatus::Compromised || m_status == SystemStatus::Warning) {
            Shutdown(); // إغلاق الطوارئ
            return SC_Result::ERR_INTEGRITY_FAIL;
        }

        // 🔓 4. الآن فقط.. وبعد التأكد أن البيئة نظيفة 100%، نقوم بفك تشفير الخزنة
        SC_Result dbResult = VaultManager::GetInstance().Initialize();
        if (dbResult == SC_Result::SUCCESS) {
            m_dbInitialized = true;
        }
        else {
            Shutdown(); // إذا فشلت الخزنة، نطفئ الحماية لتوفير الموارد
        }

        return dbResult;
    }

    int SecureCoreEngine::GetHardwareID(char* buffer, int size) {
        try {
            if (!buffer || size <= 0) return (int)SC_Result::ERR_INVALID_PARAM;
            std::string hwid = HWIDGenerator::GenerateMachineFingerprint();
            if (hwid.length() >= size) return (int)SC_Result::ERR_BUFFER_TOO_SMALL;
            strcpy_s(buffer, size, hwid.c_str());
            return (int)SC_Result::SUCCESS;
        }
        catch (...) { return (int)SC_Result::ERR_UNKNOWN; }
    }

    // =========================================================
    // دوال تهيئة الحماية (Security Init)
    // =========================================================
    ResultCode SecureCoreEngine::Initialize(const SecureCoreConfig& config) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_initialized) return ResultCode::AlreadyInitialized;

        ResultCode result = ConfigManager::GetInstance().Initialize(config);
        if (result != ResultCode::Success) return result;

        InitializeModules();
        SecureCore::SecureCoreEngine::ConnectCallbacks();

        m_initialized = true;
        m_status = SystemStatus::Healthy;

        return ResultCode::Success;
    }

    ResultCode SecureCoreEngine::InitializeFromFile(const std::wstring& configFilePath) {
        ResultCode result = ConfigManager::GetInstance().LoadFromFile(configFilePath);
        if (result != ResultCode::Success) return result;
        return Initialize(ConfigManager::GetInstance().GetConfig());
    }

    // =========================================================
    // 🛡️ تشغيل الحماية الشاملة والموضعية
    // =========================================================
    ResultCode SecureCoreEngine::ActivateGlobalSecurity() {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_initialized) return ResultCode::NotInitialized;

        ProtectionLevel level = ConfigManager::GetInstance().GetConfig().level;

        try {
            if (m_tamperResponseManager) m_tamperResponseManager->Start();
            if (m_moduleInspector) m_moduleInspector->Start();

            if (level >= ProtectionLevel::Enterprise) {
                if (m_iatIntegrityCheck) m_iatIntegrityCheck->Start();
                if (m_apiHookDetection) m_apiHookDetection->Start();
                if (m_antiDebugSystem) m_antiDebugSystem->Start();
                if (m_selfIntegrityCheck) m_selfIntegrityCheck->Start();
                if (m_vmDetector) m_vmDetector->Start();
                if (m_timeGuard) m_timeGuard->Start();
                if (m_memoryProtectionLayer) m_memoryProtectionLayer->Start();
                if (m_secureKeyHandler) m_secureKeyHandler->Start();
            }
        }
        catch (...) {}

        m_running = true;
        m_status = SystemStatus::Healthy;
        return ResultCode::Success;
    }

    ResultCode SecureCoreEngine::ProtectContentWindow(HWND hwnd) {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_initialized) return ResultCode::NotInitialized;

        try {
            if (m_screenAffinityProtection) {
                m_screenAffinityProtection->SetTargetWindow(hwnd);
                m_screenAffinityProtection->Start();
            }
            if (m_processEnumerator) m_processEnumerator->Start();
            if (m_windowEnumerator) m_windowEnumerator->Start();
        }
        catch (...) { return ResultCode::SystemError; }

        return ResultCode::Success;
    }

    ResultCode SecureCoreEngine::UnprotectContentWindow() {
        std::lock_guard<std::mutex> lock(m_mutex);
        try {
            // الإيقاف المتوازي السريع
            std::thread t1([this]() { if (m_processEnumerator) m_processEnumerator->Stop(); });
            std::thread t2([this]() { if (m_windowEnumerator) m_windowEnumerator->Stop(); });
            std::thread t3([this]() { if (m_screenAffinityProtection) m_screenAffinityProtection->Stop(); });

            if (t1.joinable()) t1.join();
            if (t2.joinable()) t2.join();
            if (t3.joinable()) t3.join();
        }
        catch (...) { return ResultCode::Success; }
        return ResultCode::Success;
    }

    ResultCode SecureCoreEngine::Stop() {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_running) return ResultCode::Success;

        try {
            if (m_secureKeyHandler) m_secureKeyHandler->Stop();
            if (m_memoryProtectionLayer) m_memoryProtectionLayer->Stop();
            if (m_selfIntegrityCheck) m_selfIntegrityCheck->Stop();
            if (m_antiDebugSystem) m_antiDebugSystem->Stop();
            if (m_vmDetector) m_vmDetector->Stop();
            if (m_timeGuard) m_timeGuard->Stop();
            if (m_apiHookDetection) m_apiHookDetection->Stop();
            if (m_iatIntegrityCheck) m_iatIntegrityCheck->Stop();

            if (m_tamperResponseManager) m_tamperResponseManager->Stop();
            if (m_moduleInspector) m_moduleInspector->Stop();
            if (m_windowEnumerator) m_windowEnumerator->Stop();
            if (m_processEnumerator) m_processEnumerator->Stop();
            if (m_screenAffinityProtection) m_screenAffinityProtection->Stop();
        }
        catch (...) {}

        m_running = false;
        m_status = SystemStatus::Healthy;

        {
            std::lock_guard<std::mutex> callbackLock(m_callbackMutex);
            if (m_statusCallback) {
                m_statusCallback(m_status, "SecureCore protection stopped");
            }
        }
        return ResultCode::Success;
    }

    // =========================================================
    // دوال الملفات (File I/O & AES)
    // =========================================================


    void* SecureCoreEngine::File_Open(const wchar_t* path, uint8_t* keyToken, int tokenSize, uint8_t* iv, uint64_t offset, uint64_t len) {
        FILE* f = nullptr;
        if (_wfopen_s(&f, path, L"rb") != 0 || !f) return nullptr;

        // حماية من المدخلات الفارغة
        if (!keyToken || tokenSize <= 0) {
            fclose(f);
            return nullptr;
        }

        SecureFileContext* ctx = new SecureFileContext();
        ctx->file = f;
        ctx->content_start = offset;
        ctx->content_len = len;
        ctx->current_offset = 0;
        ctx->wmEngine = nullptr;

        // 🛡️ قفل سياق الملف
        if (m_memoryProtectionLayer) {
            m_memoryProtectionLayer->LockMemory(ctx, sizeof(SecureFileContext));
        }

        // ================================================================
        // 🚀 فك تشفير DPAPI للحصول على المفتاح الأصلي في الذاكرة
        // ================================================================
        std::vector<uint8_t> encryptedToken(keyToken, keyToken + tokenSize);
        std::vector<uint8_t> realKey;

        if (m_secureKeyHandler) {
            realKey = m_secureKeyHandler->DecryptKey(encryptedToken);
        }
        else {
            realKey = encryptedToken;
        }

        // إذا فشل فك التشفير
        if (realKey.empty()) {
            if (m_memoryProtectionLayer) m_memoryProtectionLayer->UnlockMemory(ctx, sizeof(SecureFileContext));
            fclose(f);
            delete ctx;
            return nullptr;
        }

        // تهيئة AES بالمفتاح الحقيقي
        ctx->aes_ctx = InitAES_Core(realKey.data());

        // 🛡️ تصفير وإعدام المفتاح الحقيقي من الذاكرة فوراً بعد إطعامه لـ AES!
        if (m_memoryProtectionLayer) {
            m_memoryProtectionLayer->SecureZeroMemory(realKey.data(), realKey.size());
        }

        if (!ctx->aes_ctx) {
            if (m_memoryProtectionLayer) m_memoryProtectionLayer->UnlockMemory(ctx, sizeof(SecureFileContext));
            fclose(f);
            delete ctx;
            return nullptr;
        }

        // 🛡️ قفل سياق AES
        if (m_memoryProtectionLayer) {
            m_memoryProtectionLayer->LockMemory(ctx->aes_ctx, sizeof(AES_Context));
        }

        // 🛡️ تصفير الصندوق المشفر القادم من C# زيادة في الأمان
        if (m_memoryProtectionLayer && keyToken != nullptr) {
            m_memoryProtectionLayer->SecureZeroMemory(keyToken, tokenSize);
        }

        if (iv != nullptr) memcpy(ctx->iv, iv, 16);
        else memset(ctx->iv, 0, 16);

        ctx->pdfDoc = nullptr;
        ctx->pdfReader = nullptr;

        return (void*)ctx;
    }
 
 
    int SecureCoreEngine::File_Read(void* opaque, uint8_t* buf, unsigned int len) {
        SecureFileContext* ctx = (SecureFileContext*)opaque;
        if (!ctx || !ctx->file) return -1;

        _fseeki64(ctx->file, ctx->content_start + ctx->current_offset, SEEK_SET);
        size_t read_bytes = fread(buf, 1, len, ctx->file);

        if (read_bytes > 0) {
            bool success = ProcessChunk_Core(ctx->aes_ctx, buf, (int)read_bytes, ctx->iv, ctx->current_offset);
            if (!success) return -1;
            ctx->current_offset += read_bytes;
        }
        return (int)read_bytes;
    }

    int SecureCoreEngine::File_Seek(void* opaque, uint64_t offset) {
        SecureFileContext* ctx = (SecureFileContext*)opaque;
        if (!ctx) return -1;
        if (offset > ctx->content_len) offset = ctx->content_len;
        ctx->current_offset = offset;
        return 0;
    }

 

    void SecureCoreEngine::File_Close(void* opaque) {
        SecureFileContext* ctx = (SecureFileContext*)opaque;
        if (ctx) {

            // 🔥 إغلاق وتدمير مستند PDFium إذا كان مفتوحاً (التنظيف النهائي)
            if (ctx->pdfDoc) FPDF_CloseDocument(ctx->pdfDoc);
            if (ctx->pdfReader) delete ctx->pdfReader;

            if (ctx->file) fclose(ctx->file);

            if (ctx->wmEngine != nullptr) {
                delete ctx->wmEngine;
                ctx->wmEngine = nullptr; 
            }

            if (ctx->aes_ctx) {
                // 🛡️ [حماية الذاكرة 4]: فك قفل AES_Context ثم تدميره
                if (m_memoryProtectionLayer) {
                    m_memoryProtectionLayer->UnlockMemory(ctx->aes_ctx, sizeof(AES_Context));
                }
                CleanupAES_Core(ctx->aes_ctx);
            }

            // 🛡️ [حماية الذاكرة 5]: فك قفل SecureFileContext ثم تدميره
            if (m_memoryProtectionLayer) {
                m_memoryProtectionLayer->UnlockMemory(ctx, sizeof(SecureFileContext));
            }
            delete ctx;
        }
    }
    // =========================================================
    // دوال الفهرس والميتاداتا
    // =========================================================
    // =========================================================
 
    void* SecureCoreEngine::HeaderCrypto_Init(uint8_t* keyToken, int tokenSize) {
        if (!keyToken || tokenSize <= 0) return nullptr;

        // 1. استلام الصندوق المغلق
        std::vector<uint8_t> encryptedToken(keyToken, keyToken + tokenSize);
        std::vector<uint8_t> realKey;

        // 🚀 2. فك التشفير اللحظي بـ DPAPI
        if (m_secureKeyHandler) {
            realKey = m_secureKeyHandler->DecryptKey(encryptedToken);
        }
        else {
            realKey = encryptedToken;
        }

        if (realKey.empty()) return nullptr;

        // 3. تهيئة محرك AES للميتاداتا
        AES_Context* ctx = InitAES_Core(realKey.data());

        // 🛡️ 4. التنظيف العسكري وحماية الذاكرة
        if (m_memoryProtectionLayer) {
            // أ. قفل سياق AES في الـ RAM لمنع تسريبه للقرص
            if (ctx) m_memoryProtectionLayer->LockMemory(ctx, sizeof(AES_Context));

            // ب. إعدام المفتاح الحقيقي من الذاكرة فوراً
            m_memoryProtectionLayer->SecureZeroMemory(realKey.data(), realKey.size());

            // ج. إعدام الصندوق الوارد من C# زيادة في الأمان
            //m_memoryProtectionLayer->SecureZeroMemory(keyToken, tokenSize);
        }

        return (void*)ctx;
    }

    bool SecureCoreEngine::HeaderCrypto_Process(void* ctxPtr, uint8_t* data, int length, uint8_t* iv, long long offset) {
        if (!ctxPtr) return false;
        AES_Context* ctx = (AES_Context*)ctxPtr;
        return ProcessChunk_Core(ctx, data, length, iv, offset);
    }

    void SecureCoreEngine::HeaderCrypto_Close(void* opaque) {
        AES_Context* ctx = (AES_Context*)opaque;
        if (ctx) {
            // 🛡️ فك القفل عن الذاكرة حتى يستطيع نظام التشغيل تنظيفها
            if (m_memoryProtectionLayer) {
                m_memoryProtectionLayer->UnlockMemory(ctx, sizeof(AES_Context));
            }
            CleanupAES_Core(ctx);
        }
    }

    // =========================================================
    // دوال الرخص (Licenses & Vault)
    // =========================================================
    SC_Result SecureCoreEngine::ImportLicense(const std::string& contentId, const std::string& rawKeyHex) {
        if (!m_dbInitialized) return SC_Result::ERR_NOT_INITIALIZED;
        if (contentId.empty() || rawKeyHex.empty()) return SC_Result::ERR_INVALID_PARAM;

        try {
            std::string hwid = HWIDGenerator::GenerateMachineFingerprint();
            auto localLockKey = CryptoWrapper::HexToBytes(hwid);
            auto contentKeyBytes = CryptoWrapper::HexToBytes(rawKeyHex);
      /*      auto iv = CryptoWrapper::GenerateRandomBytes(16);
            auto encryptedBytes = CryptoWrapper::AES_Encrypt(contentKeyBytes, localLockKey, iv);*/
            // 🔥 [تطبيق SecureKeyHandler 1]: توليد عشوائية عسكرية من نواة الويندوز
            std::vector<uint8_t> iv;
            if (m_secureKeyHandler) {
                iv = m_secureKeyHandler->GenerateRandomBytes(16);
            }
            else {
                iv = CryptoWrapper::GenerateRandomBytes(16); // خطة بديلة لو فشل المحرك
            }

            auto encryptedBytes = CryptoWrapper::AES_Encrypt(contentKeyBytes, localLockKey, iv);
            std::vector<unsigned char> finalBlob = iv;
            finalBlob.insert(finalBlob.end(), encryptedBytes.begin(), encryptedBytes.end());

            LicenseInfo license;
            license.contentId = contentId;
            license.encryptedKey = CryptoWrapper::BytesToHex(finalBlob);

            return VaultManager::GetInstance().StoreLicense(license);
        }
        catch (...) { return SC_Result::ERR_CRYPTO_FAIL; }
    }

    SC_Result SecureCoreEngine::GetDecryptedKey(const std::string& contentId, std::string& outRawKeyHex) {
        if (!m_dbInitialized) return SC_Result::ERR_NOT_INITIALIZED;
        try {
            LicenseInfo storedLicense;
            SC_Result dbRes = VaultManager::GetInstance().GetLicense(contentId, storedLicense);
            if (dbRes != SC_Result::SUCCESS) return dbRes;

            auto fullBlob = CryptoWrapper::HexToBytes(storedLicense.encryptedKey);
            if (fullBlob.size() < 17) return SC_Result::ERR_INVALID_FORMAT;

            std::vector<unsigned char> iv(fullBlob.begin(), fullBlob.begin() + 16);
            std::vector<unsigned char> cipherText(fullBlob.begin() + 16, fullBlob.end());

            std::string hwid = HWIDGenerator::GenerateMachineFingerprint();
            auto localLockKey = CryptoWrapper::HexToBytes(hwid);
            auto rawKeyBytes = CryptoWrapper::AES_Decrypt(cipherText, localLockKey, iv);

            outRawKeyHex = CryptoWrapper::BytesToHex(rawKeyBytes);
            return SC_Result::SUCCESS;
        }
        catch (...) { return SC_Result::ERR_INTEGRITY_FAIL; }
    }
 
    int SecureCoreEngine::GetDecryptedKeyToBuffer(const char* contentId, uint8_t* outKeyBuffer, int size, int* outTokenSize) {
        try {
            if (!contentId || !outKeyBuffer || !outTokenSize || size <= 0) return (int)SC_Result::ERR_INVALID_PARAM;

            // 1. جلب المفتاح الأصلي
            std::string rawKeyHex;
            SC_Result res = GetDecryptedKey(contentId, rawKeyHex);
            if (res != SC_Result::SUCCESS) return (int)res;

            // 2. تحويل النص إلى بايتات حقيقية
            auto rawKeyBytes = CryptoWrapper::HexToBytes(rawKeyHex);

            // 🚀 3. تشفير المفتاح باستخدام DPAPI (تغليفه)
            std::vector<uint8_t> encryptedToken;
            if (m_secureKeyHandler) {
                encryptedToken = m_secureKeyHandler->EncryptKey(rawKeyBytes);
            }
            else {
                encryptedToken = rawKeyBytes;
            }

            // 4. التحقق من أن حجم الـ Buffer القادم من C# يكفي للصندوق المشفر
            if (encryptedToken.size() > (size_t)size) {
                if (m_memoryProtectionLayer) m_memoryProtectionLayer->SecureZeroMemory(rawKeyBytes.data(), rawKeyBytes.size());
                return (int)SC_Result::ERR_BUFFER_TOO_SMALL;
            }

            // 5. نسخ الصندوق المشفر إلى Buffer وتحديد حجمه الدقيق لـ C#
            memcpy(outKeyBuffer, encryptedToken.data(), encryptedToken.size());
            *outTokenSize = (int)encryptedToken.size();

            // 🛡️ 6. مسح المفتاح الأصلي المكشوف من الذاكرة فوراً!
            if (m_memoryProtectionLayer) {
                m_memoryProtectionLayer->SecureZeroMemory(rawKeyBytes.data(), rawKeyBytes.size());
            }

            return (int)SC_Result::SUCCESS;
        }
        catch (...) { return (int)SC_Result::ERR_UNKNOWN; }

    }
   
    SC_Result SecureCoreEngine::ClearLicenseKey() {
        if (!m_dbInitialized) return SC_Result::ERR_NOT_INITIALIZED;
        try {
            SC_Result dbRes = VaultManager::GetInstance().ClearAllLicenses();
            if (dbRes != SC_Result::SUCCESS) return dbRes;
            return SC_Result::SUCCESS;
        }
        catch (...) { return SC_Result::ERR_INTEGRITY_FAIL; }
    }

  
    // =========================================================
    // دوال العلامة المائية والأمان (Watermark & System Integrity)
    // =========================================================
    void SecureCoreEngine::Set_Watermark_Config(void* opaque, int vidW, int vidH, int wmW, int wmH, uint8_t* pixelData, int mode) {
        SecureFileContext* ctx = (SecureFileContext*)opaque;
        if (!ctx) return;

        if (ctx->wmEngine == nullptr) {
            ctx->wmEngine = new WatermarkEngine();
        }

        WatermarkConfig cfg = { };
        cfg.width = wmW;
        cfg.height = wmH;
        cfg.pixelData = pixelData;
        cfg.mode = static_cast<WatermarkMode>(mode);
        cfg.speedX = 2;
        cfg.speedY = 2;

        ctx->wmEngine->Init(vidW, vidH, cfg);
    }

    void SecureCoreEngine::Apply_Watermark(void* opaque, uint8_t* frameBuffer, int stride) {
        SecureFileContext* ctx = (SecureFileContext*)opaque;
        if (!ctx || !ctx->wmEngine) return;
        ctx->wmEngine->BurnWatermark(frameBuffer, stride);
    }

 
    // =========================================================
    // دوال الـ PDF 
    // =========================================================
    struct SecurePDFReader : public FPDF_FILEACCESS {
        void* ctx;
        static int GetBlock(void* param, unsigned long position, unsigned char* pBuf, unsigned long size) {
            SecurePDFReader* reader = (SecurePDFReader*)param;
            if (!reader || !reader->ctx || !pBuf) return 0;

            SecureCoreEngine::GetInstance().File_Seek(reader->ctx, position);
            int bytesRead = SecureCoreEngine::GetInstance().File_Read(reader->ctx, pBuf, size);
            return (bytesRead > 0) ? 1 : 0;
        }
        SecurePDFReader(void* fileCtx, unsigned long fileLen) {
            m_FileLen = fileLen;
            m_GetBlock = GetBlock;
            m_Param = this;
            ctx = fileCtx;
        }
    };

    bool g_isPdfEngineInitialized = false;

    // 💡 دالة مساعدة مخفية (Helper) لضمان تحميل المستند مرة واحدة فقط
    FPDF_DOCUMENT GetOrLoadPDF(SecureFileContext* ctx) {
        if (!ctx) return nullptr;

        // إذا لم يتم تحميل المستند من قبل، قم بتحميله الآن واحتفظ به!
        if (ctx->pdfDoc == nullptr) {
            ctx->pdfReader = new SecurePDFReader(ctx, ctx->content_len);
            ctx->pdfDoc = FPDF_LoadCustomDocument(ctx->pdfReader, NULL);
        }
        // إذا كان محملاً مسبقاً، أعده فوراً دون إضاعة الوقت!
        return ctx->pdfDoc;
    }

    void SecureCoreEngine::PDF_Init() {
        if (g_isPdfEngineInitialized) return;
        FPDF_LIBRARY_CONFIG config;
        config.version = 2;
        config.m_pUserFontPaths = NULL;
        config.m_pIsolate = NULL;
        config.m_v8EmbedderSlot = 0;

        FPDF_InitLibraryWithConfig(&config);
        InitGDI();
        g_isPdfEngineInitialized = true;
    }

    void SecureCoreEngine::PDF_Shutdown() {
        FPDF_DestroyLibrary();
        DestroyGDI();
    }

    int SecureCoreEngine::GetPageCount(void* fileCtx, unsigned long fileLength) {
        SecureFileContext* ctx = (SecureFileContext*)fileCtx;
        FPDF_DOCUMENT doc = GetOrLoadPDF(ctx);

        if (!doc) return 0;
        return FPDF_GetPageCount(doc);
    }

    bool SecureCoreEngine::GetPageSize(void* fileCtx, unsigned long fileLength, int pageIndex, double* width, double* height) {
        SecureFileContext* ctx = (SecureFileContext*)fileCtx;
        FPDF_DOCUMENT doc = GetOrLoadPDF(ctx);

        if (!doc) return false;
        return FPDF_GetPageSizeByIndex(doc, pageIndex, width, height) != 0;
    }

    bool SecureCoreEngine::RenderPDFPage_Secure(void* fileCtx, int pageIndex, int width, int height, void* outBuffer, const wchar_t* watermark) {
        if (!fileCtx || !outBuffer) return false;

        SecureFileContext* ctx = (SecureFileContext*)fileCtx;

        // 🚀 الحصول على المستند فوراً من الذاكرة (بدون إعادة قراءة الفهرس)
        FPDF_DOCUMENT doc = GetOrLoadPDF(ctx);
        if (!doc) return false;

        // تحميل الصفحة المطلوبة فقط
        FPDF_PAGE page = FPDF_LoadPage(doc, pageIndex);
        if (!page) return false;

        FPDF_BITMAP bitmap = FPDFBitmap_CreateEx(width, height, FPDFBitmap_BGRA, outBuffer, width * 4);
        FPDFBitmap_FillRect(bitmap, 0, 0, width, height, 0xFFFFFFFF);
        FPDF_RenderPageBitmap(bitmap, page, 0, 0, width, height, 0, FPDF_ANNOT | FPDF_LCD_TEXT);

        if (watermark != nullptr && watermark[0] != L'\0') {
            BurnWatermarkOnPixels(outBuffer, width, height, width * 4, watermark);
        }

        FPDFBitmap_Destroy(bitmap);
        FPDF_ClosePage(page);

        return true;
    }
    // =========================================================
    // دوال الحماية المتبقية (Threats & Modules)
    // =========================================================
    void SecureCoreEngine::SetTargetWindow(HWND hwnd) {
        if (m_screenAffinityProtection) {
            m_screenAffinityProtection->SetTargetWindow(hwnd);
        }
    }

    void SecureCoreEngine::HandleThreat(const ThreatEvent& event) {
        try {
            m_stats.threatsDetected++;
            ThreatLevel level = event.level;

            if (level >= ThreatLevel::Critical) m_status = SystemStatus::Compromised;
            else if (level >= ThreatLevel::High) m_status = SystemStatus::Warning;

            if (m_tamperResponseManager) {
                m_tamperResponseManager->HandleThreat(event);
            }

            {
                std::lock_guard<std::mutex> callbackLock(m_callbackMutex);
                if (m_threatCallback) m_threatCallback(event);
            }
        }
        catch (...) {}
    }

    SystemStatus SecureCoreEngine::GetSystemStatus() const {
        return m_status;
    }

    std::string SecureCoreEngine::GetStatistics() const {
        std::ostringstream oss;
        oss << "{"
            << "\"version\":\"" << (SECURECORE_VERSION ? SECURECORE_VERSION : "1.0.0") << "\","
            << "\"status\":" << static_cast<int>(m_status) << ","
            << "\"threatsDetected\":" << m_stats.threatsDetected << ","
            << "\"threatsBlocked\":" << m_stats.threatsBlocked << ","
            << "\"scansPerformed\":" << m_stats.scansPerformed << ","
            << "\"integrityChecks\":" << m_stats.integrityChecks << ","
            << "\"renderingSuspensions\":" << m_stats.renderingSuspensions << ","
            << "\"modules\":{";

        try {
            std::vector<IProtectionModule*> modules;
            if (m_screenAffinityProtection) modules.push_back(m_screenAffinityProtection.get());
            if (m_processEnumerator) modules.push_back(m_processEnumerator.get());
            if (m_windowEnumerator) modules.push_back(m_windowEnumerator.get());
            if (m_moduleInspector) modules.push_back(m_moduleInspector.get());
            if (m_iatIntegrityCheck) modules.push_back(m_iatIntegrityCheck.get());
            if (m_apiHookDetection) modules.push_back(m_apiHookDetection.get());
            if (m_antiDebugSystem) modules.push_back(m_antiDebugSystem.get());
            if (m_selfIntegrityCheck) modules.push_back(m_selfIntegrityCheck.get());
            if (m_vmDetector) modules.push_back(m_vmDetector.get());

            bool first = true;
            for (auto* module : modules) {
                if (!module) continue;
                if (!first) oss << ",";
                oss << "\"" << module->GetModuleName() << "\":" << module->GetStatistics();
                first = false;
            }
        }
        catch (...) {}
        oss << "}}";
        return oss.str();
    }

    const SecureCoreConfig& SecureCoreEngine::GetConfig() const {
        return ConfigManager::GetInstance().GetConfig();
    }

    ResultCode SecureCoreEngine::UpdateConfiguration(const SecureCoreConfig& config) {
        std::lock_guard<std::mutex> lock(m_mutex);
        ResultCode result = ConfigManager::GetInstance().Initialize(config);
        if (result != ResultCode::Success) return result;
        return ResultCode::Success;
    }

    std::vector<ThreatEvent> SecureCoreEngine::ForceScan() {
        std::vector<ThreatEvent> allThreats;
        try {
            if (m_processEnumerator) { try { m_processEnumerator->ScanProcesses(); } catch (...) {} }
            if (m_windowEnumerator) { try { m_windowEnumerator->ScanWindows(); } catch (...) {} }
            if (m_iatIntegrityCheck) { try { m_iatIntegrityCheck->CheckIATIntegrity(); } catch (...) {} }
            if (m_apiHookDetection) {
                try {
                    auto hooks = m_apiHookDetection->ScanForHooks();
                    allThreats.insert(allThreats.end(), hooks.begin(), hooks.end());
                }
                catch (...) {}
            }
            if (m_antiDebugSystem) { try { m_antiDebugSystem->IsDebuggerPresent(); } catch (...) {} }
            if (m_selfIntegrityCheck) { try { m_selfIntegrityCheck->CheckIntegrity(); } catch (...) {} }
            if (m_vmDetector) { try { m_vmDetector->ForceCheck(); } catch (...) {} }
        }
        catch (...) {}
        return allThreats;
    }

    void SecureCoreEngine::RegisterThreatCallback(ThreatCallback callback) {
        std::lock_guard<std::mutex> lock(m_callbackMutex);
        m_threatCallback = callback;
    }

    void SecureCoreEngine::RegisterStatusCallback(StatusCallback callback) {
        std::lock_guard<std::mutex> lock(m_callbackMutex);
        m_statusCallback = callback;
    }

    void SecureCoreEngine::InitializeModules() {
        ProtectionLevel level = ConfigManager::GetInstance().GetConfig().level;

        m_screenAffinityProtection = std::make_unique<ScreenAffinityProtection>();
        m_screenAffinityProtection->Initialize();

        m_processEnumerator = std::make_unique<ProcessEnumerator>();
        m_processEnumerator->Initialize();

        m_windowEnumerator = std::make_unique<WindowEnumerator>();
        m_windowEnumerator->Initialize();

        m_moduleInspector = std::make_unique<ModuleInspector>();
        m_moduleInspector->Initialize();

        m_threatClassifier = std::make_unique<ThreatClassifier>();

        m_tamperResponseManager = std::make_unique<TamperResponseManager>();
        m_tamperResponseManager->Initialize();

        if (level >= ProtectionLevel::Enterprise) {
         
            m_iatIntegrityCheck = std::make_unique<IATIntegrityCheck>();
            m_iatIntegrityCheck->Initialize();

            m_apiHookDetection = std::make_unique<APIHookDetection>();
            m_apiHookDetection->Initialize();

            m_antiDebugSystem = std::make_unique<AntiDebugSystem>();
            m_antiDebugSystem->Initialize();

            m_selfIntegrityCheck = std::make_unique<SelfIntegrityCheck>();
            m_selfIntegrityCheck->Initialize();

            m_vmDetector = std::make_unique<VmEnvironmentDetector>();
            m_vmDetector->Initialize();

            m_timeGuard = std::make_unique<TimeIntegrityGuard>();
            m_timeGuard->Initialize();

            m_memoryProtectionLayer = std::make_unique<MemoryProtectionLayer>();
            m_memoryProtectionLayer->Initialize();

            m_secureKeyHandler = std::make_unique<SecureKeyHandler>();
            m_secureKeyHandler->Initialize();
        }
    }

    void __stdcall SecureCoreEngine::RouteThreatEvent(ThreatEvent event) {
        SecureCoreEngine::GetInstance().HandleThreat(event);
    }

    void SecureCoreEngine::ConnectCallbacks() {
        if (m_screenAffinityProtection) m_screenAffinityProtection->SetThreatCallback(&SecureCoreEngine::RouteThreatEvent);
        if (m_processEnumerator) m_processEnumerator->SetThreatCallback(&SecureCoreEngine::RouteThreatEvent);
        if (m_windowEnumerator) m_windowEnumerator->SetThreatCallback(&SecureCoreEngine::RouteThreatEvent);
        if (m_moduleInspector) m_moduleInspector->SetThreatCallback(&SecureCoreEngine::RouteThreatEvent);
        if (m_iatIntegrityCheck) m_iatIntegrityCheck->SetThreatCallback(&SecureCoreEngine::RouteThreatEvent);
        if (m_apiHookDetection) m_apiHookDetection->SetThreatCallback(&SecureCoreEngine::RouteThreatEvent);
        if (m_antiDebugSystem) m_antiDebugSystem->SetThreatCallback(&SecureCoreEngine::RouteThreatEvent);
        if (m_selfIntegrityCheck) m_selfIntegrityCheck->SetThreatCallback(&SecureCoreEngine::RouteThreatEvent);
        if (m_vmDetector) m_vmDetector->SetThreatCallback(&SecureCoreEngine::RouteThreatEvent);
        if (m_timeGuard) m_timeGuard->SetThreatCallback(&SecureCoreEngine::RouteThreatEvent);
    }

} // namespace SecureCore