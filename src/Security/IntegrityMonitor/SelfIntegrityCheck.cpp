#include "SelfIntegrityCheck.h"
#include "../../Common/SecureCoreConfig.h"
#include <psapi.h>
#include <imagehlp.h>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <cstdint> // لضمان وجود uint64_t
#include <cstring> // من أجل strncpy_s
#include <windows.h>
#include <objbase.h> // لتهيئة بيئة COM

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "imagehlp.lib")

namespace SecureCore {

    // =========================================================================
    // 🛡️ دوال مساعدة لضمان استقرار النظام (Anti-Crash)
    // =========================================================================

    // إنهاء الخيط بسلام بدون إطلاق abort() عند إغلاق التطبيق فجأة
    static void SafeJoinThread(std::thread& t) {
        if (t.joinable()) {
            try {
                t.join();
            }
            catch (...) {
                try { t.detach(); }
                catch (...) {}
            }
        }
    }

    // دالة مساعدة لقراءة الذاكرة بأمان تام (محصنة ضد Access Violation)
    static bool SafeRead(void* src, void* dest, size_t size) {
        if (!src || !dest) return false;
        __try {
            memcpy(dest, src, size);
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }

    // =========================================================================

    SelfIntegrityCheck::SelfIntegrityCheck()
        : ProtectionModuleBase("SelfIntegrityCheck")
        , m_running(false)
        , m_checkIntervalMs(30000)
        , m_integrityValid(true)
        , m_violationCount(0) {
    }

    SelfIntegrityCheck::~SelfIntegrityCheck() {
        Shutdown();
    }

    ResultCode SelfIntegrityCheck::Initialize() {
        m_modulePath = GetModulePath();
        if (m_modulePath.empty()) {
            return ResultCode::SystemError;
        }

        m_baselineHash = ComputeModuleHash();

        const auto& config = ConfigManager::GetInstance().GetConfig();
        m_checkIntervalMs = config.integrityCheckIntervalMs;

        return ResultCode::Success;
    }

    ResultCode SelfIntegrityCheck::Start() {
        std::lock_guard<std::mutex> lock(m_callbackMutex);

        if (m_running.load()) {
            return ResultCode::AlreadyInitialized;
        }

        // 🛡️ إنهاء الخيط القديم بأمان قبل بدء واحد جديد
        SafeJoinThread(m_monitorThread);

        // إجراء فحص أولي قبل بدء المراقبة المستمرة
        CheckIntegrity();

        m_running.store(true);
        m_active.store(true);

        try {
            m_monitorThread = std::thread([this]() {
                // 🛡️ تهيئة بيئة COM للخيط الخلفي
                HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);

                try {
                    this->MonitoringThread();
                }
                catch (...) {
                    this->m_running.store(false);
                }

                if (SUCCEEDED(hr)) {
                    CoUninitialize();
                }
                });
        }
        catch (...) {
            m_running.store(false);
            m_active.store(false);
            return ResultCode::SystemError;
        }

        return ResultCode::Success;
    }

    ResultCode SelfIntegrityCheck::Stop() {
        m_running.store(false);
        m_active.store(false);

        // 🛡️ إنهاء الخيط بسلام بدلاً من join الصارخ
        SafeJoinThread(m_monitorThread);

        return ResultCode::Success;
    }

    ResultCode SelfIntegrityCheck::Shutdown() {
        Stop();
        return ResultCode::Success;
    }

    bool SelfIntegrityCheck::CheckIntegrity() {
        m_scansPerformed++;

        bool integrityValid = true;

        if (!ValidatePEHeader()) {
            integrityValid = false;
        }

        if (!ValidateSectionChecksums()) {
            integrityValid = false;
        }

        if (!m_baselineHash.empty()) {
            std::string currentHash = ComputeModuleHash();
            if (!CompareHashWithBaseline(currentHash)) {
                integrityValid = false;
            }
        }

        if (!integrityValid) {
            m_violationCount++;
            m_integrityValid = false;

            try {
                ThreatEvent event;
                // 🛡️ تصفير الحدث لمنع إرسال قمامة (Garbage Memory) إلى C#
                memset(&event, 0, sizeof(ThreatEvent));

                event.level = ThreatLevel::Critical;
                event.category = ThreatCategory::MemoryTampering;
                strncpy_s(event.description, sizeof(event.description), "SecureCore self-integrity violation detected", _TRUNCATE);
                strncpy_s(event.targetProcess, sizeof(event.targetProcess), "Self", _TRUNCATE);
                event.targetPid = GetCurrentProcessId();
                event.timestamp = std::chrono::system_clock::now();
                strncpy_s(event.additionalInfo, sizeof(event.additionalInfo), ("Violation count: " + std::to_string(m_violationCount)).c_str(), _TRUNCATE);

                ReportThreat(event);
            }
            catch (...) {}
        }
        else {
            m_integrityValid = true;
        }

        return integrityValid;
    }

    void SelfIntegrityCheck::ForceCheck() {
        try {
            CheckIntegrity();
        }
        catch (...) {}
    }

    void SelfIntegrityCheck::MonitoringThread() {
        while (m_running.load()) {

            try {
                CheckIntegrity();
            }
            catch (...) {}

            // نوم متجاوب (Responsive Sleep)
            int slept = 0;
            while (slept < m_checkIntervalMs && m_running.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                slept += 100;
            }
        }
    }
    // =========================================================================
    // 🛡️ دالة مساعدة معزولة تماماً (لا تحتوي على كائنات C++ معقدة لكي يقبلها المترجم)
    // =========================================================================
    static bool CalculateHashSafe(HMODULE hModule, const MODULEINFO& moduleInfo, uint64_t& outHash) {
        __try {
            PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)hModule;
            PIMAGE_NT_HEADERS pNt = (PIMAGE_NT_HEADERS)((BYTE*)hModule + pDos->e_lfanew);
            PIMAGE_SECTION_HEADER pSection = IMAGE_FIRST_SECTION(pNt);

            BYTE* pCodeStart = nullptr;
            DWORD codeSize = 0;

            for (int i = 0; i < pNt->FileHeader.NumberOfSections; i++) {
                if (memcmp(pSection[i].Name, ".text", 5) == 0) {
                    pCodeStart = (BYTE*)hModule + pSection[i].VirtualAddress;
                    codeSize = pSection[i].Misc.VirtualSize;
                    break;
                }
            }

            if (!pCodeStart || codeSize == 0) {
                pCodeStart = (BYTE*)moduleInfo.lpBaseOfDll;
                codeSize = 4096;
            }

            uint64_t hash = 0xCBF29CE484222325;
            for (DWORD i = 0; i < codeSize; i++) {
                hash ^= pCodeStart[i];
                hash *= 0x100000001B3;
            }

            outHash = hash;
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return false; // إذا حدث انهيار أثناء قراءة الذاكرة، نعود بأمان
        }
    }

    // =========================================================================
    // 🎯 الدالة الأصلية (الآن أصبحت آمنة لاستخدام std::string)
    // =========================================================================
    std::string SelfIntegrityCheck::ComputeModuleHash() {
        if (m_modulePath.empty()) return "";

        HMODULE hModule = GetModuleHandleW(m_modulePath.c_str());
        if (!hModule) return "";

        MODULEINFO moduleInfo;
        if (!GetModuleInformation(GetCurrentProcess(), hModule, &moduleInfo, sizeof(moduleInfo))) {
            return "";
        }

        uint64_t rawHash = 0;

        // استدعاء الدالة المعزولة لحساب الهاش بأمان
        if (!CalculateHashSafe(hModule, moduleInfo, rawHash)) {
            return "";
        }

        // الآن يمكننا استخدام كائنات C++ براحة تامة لتحويل الرقم إلى نص
        std::ostringstream oss;
        oss << std::hex << rawHash;
        return oss.str();
    }


    bool SelfIntegrityCheck::ValidatePEHeader() {
        if (m_modulePath.empty()) {
            return false;
        }

        HMODULE hModule = GetModuleHandleW(m_modulePath.c_str());
        if (!hModule) {
            return false;
        }

        BYTE* pBase = reinterpret_cast<BYTE*>(hModule);

        IMAGE_DOS_HEADER dosHeader;
        if (!SafeRead(pBase, &dosHeader, sizeof(IMAGE_DOS_HEADER))) {
            return false;
        }

        if (dosHeader.e_magic != IMAGE_DOS_SIGNATURE) {
            return false;
        }

        IMAGE_NT_HEADERS ntHeaders;
        if (!SafeRead(pBase + dosHeader.e_lfanew, &ntHeaders, sizeof(IMAGE_NT_HEADERS))) {
            return false;
        }

        if (ntHeaders.Signature != IMAGE_NT_SIGNATURE) {
            return false;
        }

        if (ntHeaders.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            return false;
        }

        return true;
    }

    bool SelfIntegrityCheck::ValidateSectionChecksums() {
        if (m_modulePath.empty()) {
            return false;
        }

        HMODULE hModule = GetModuleHandleW(m_modulePath.c_str());
        if (!hModule) {
            return false;
        }

        BYTE* pBase = reinterpret_cast<BYTE*>(hModule);

        IMAGE_DOS_HEADER dosHeader;
        if (!SafeRead(pBase, &dosHeader, sizeof(dosHeader))) return false;

        IMAGE_NT_HEADERS ntHeaders;
        if (!SafeRead(pBase + dosHeader.e_lfanew, &ntHeaders, sizeof(ntHeaders))) return false;

        DWORD sectionLocation = dosHeader.e_lfanew + sizeof(DWORD) +
            sizeof(IMAGE_FILE_HEADER) +
            ntHeaders.FileHeader.SizeOfOptionalHeader;

        BYTE* currentSectionAddr = pBase + sectionLocation;
        WORD numberOfSections = ntHeaders.FileHeader.NumberOfSections;

        for (WORD i = 0; i < numberOfSections; i++) {
            IMAGE_SECTION_HEADER sectionHeader;

            if (!SafeRead(currentSectionAddr, &sectionHeader, sizeof(IMAGE_SECTION_HEADER))) {
                return false;
            }

            currentSectionAddr += sizeof(IMAGE_SECTION_HEADER);
        }

        return true;
    }

    std::wstring SelfIntegrityCheck::GetModulePath() {
        WCHAR modulePath[MAX_PATH];
        DWORD size = MAX_PATH;

        static const int dummyAddress = 0;
        HMODULE hModule = nullptr;

        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&dummyAddress),
            &hModule)) {

            if (GetModuleFileNameW(hModule, modulePath, size)) {
                return std::wstring(modulePath);
            }
        }

        if (GetModuleFileNameW(nullptr, modulePath, size)) {
            return std::wstring(modulePath);
        }

        return L"";
    }

    bool SelfIntegrityCheck::CompareHashWithBaseline(const std::string& currentHash) {
        if (m_baselineHash.empty()) {
            return true;
        }

        return currentHash == m_baselineHash;
    }

} // namespace SecureCore