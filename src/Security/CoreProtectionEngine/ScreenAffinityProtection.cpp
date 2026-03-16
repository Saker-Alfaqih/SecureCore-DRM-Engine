#include "ScreenAffinityProtection.h"
#include "../../Common/SecureCoreConfig.h"
#include <windows.h> // 🛡️ ضروري لدعم SEH
#include <dwmapi.h>
#include <cstring> // من أجل strncpy_s
#include <vector>  

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "user32.lib")

namespace SecureCore {

    // Windows 10 version 2004 (19041) and later supports WDA_EXCLUDEFROMCAPTURE
#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

    // =========================================================================
    // 🛡️ غرف العزل الآمنة (SEH Quarantine Zones) 
    // حماية تفاعل C++ مع واجهات النوافذ (HWND) الخاصة بـ C# لمنع انهيار النظام
    // =========================================================================

    static BOOL SafeSetWindowDisplayAffinity_SEH(HWND hwnd, DWORD affinity) {
        if (!hwnd || !IsWindow(hwnd)) return FALSE;
        __try {
            return SetWindowDisplayAffinity(hwnd, affinity);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return FALSE;
        }
    }

    static BOOL SafeGetWindowDisplayAffinity_SEH(HWND hwnd, DWORD* affinity) {
        if (!hwnd || !IsWindow(hwnd) || !affinity) return FALSE;
        __try {
            return GetWindowDisplayAffinity(hwnd, affinity);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return FALSE;
        }
    }

    // =========================================================================

    ScreenAffinityProtection::ScreenAffinityProtection()
        : ProtectionModuleBase("ScreenAffinityProtection")
        , m_targetWindow(nullptr)
        , m_running(false)
        , m_reapplyIntervalMs(5000)
        , m_affinityApplied(false) {
    }

    ScreenAffinityProtection::~ScreenAffinityProtection() {
        Shutdown();
    }

    ResultCode ScreenAffinityProtection::Initialize() {
        try {
            const auto& config = ConfigManager::GetInstance().GetConfig();
            m_reapplyIntervalMs = config.affinityReapplyIntervalMs;
        }
        catch (...) {}
        return ResultCode::Success;
    }

    ResultCode ScreenAffinityProtection::Start() {
        if (m_running.load()) {
            return ResultCode::AlreadyInitialized;
        }

        // 🛡️ الحماية ضد خطأ abort() عند تشغيل فيديو جديد وفيديو قديم لا يزال يعمل
        try {
            if (m_monitorThread.joinable()) {
                m_monitorThread.join();
            }
        }
        catch (...) {}

        // محاولة تفعيل الحماية فوراً
        ResultCode result = ApplyAffinity();
        if (result != ResultCode::Success) {
            // لا نوقف العمل إذا فشلت التفعيل المبدئي، قد تظهر النافذة لاحقاً
        }

        m_running.store(true);
        m_active.store(true);

        // 🛡️ حماية إنشاء الخيط
        try {
            m_monitorThread = std::thread(&ScreenAffinityProtection::MonitoringThread, this);
        }
        catch (...) {
            m_running.store(false);
            m_active.store(false);
            return ResultCode::SystemError;
        }

        return ResultCode::Success;
    }

    ResultCode ScreenAffinityProtection::Stop() {
        m_running.store(false);
        m_active.store(false);

        try {
            if (m_monitorThread.joinable()) {
                m_monitorThread.join();
            }
        }
        catch (...) {}

        return ResultCode::Success;
    }

    ResultCode ScreenAffinityProtection::Shutdown() {
        Stop();

        // إزالة الحماية عند الإغلاق التام (إن أمكن)
        try {
            HWND hwnd = GetTargetWindow();
            if (hwnd && IsWindow(hwnd)) {
                SafeSetWindowDisplayAffinity_SEH(hwnd, WDA_NONE);
            }
        }
        catch (...) {}

        return ResultCode::Success;
    }

    void ScreenAffinityProtection::SetTargetWindow(HWND hwnd) {
        std::lock_guard<std::mutex> lock(m_windowMutex);
        m_targetWindow = hwnd;
    }

    ResultCode ScreenAffinityProtection::ApplyAffinity() {
        try {
            HWND hwnd = GetTargetWindow();
            if (!hwnd) {
                return ResultCode::InvalidParameter;
            }

            // محاولة استخدام الحماية القوية (إخفاء عن برامج التصوير فقط)
            BOOL result = SafeSetWindowDisplayAffinity_SEH(hwnd, WDA_EXCLUDEFROMCAPTURE);

            if (result) {
                m_affinityApplied = true;
                m_lastAffinityTime = std::chrono::system_clock::now();
                return ResultCode::Success;
            }

            // في حال فشل الحماية القوية (ويندوز قديم)، نستخدم الحماية العادية (شاشة سوداء للجميع)
            result = SafeSetWindowDisplayAffinity_SEH(hwnd, WDA_MONITOR);

            if (result) {
                m_affinityApplied = true;
                m_lastAffinityTime = std::chrono::system_clock::now();
                return ResultCode::Success;
            }

            m_affinityApplied = false;

            // إذا فشلنا تماماً، نرسل إنذاراً للواجهة
            ThreatEvent event;
            event.level = ThreatLevel::Medium;
            event.category = ThreatCategory::ScreenRecording;

            // 🛡️ استخدام _TRUNCATE للحماية من انهيار الذاكرة
            strncpy_s(event.description, sizeof(event.description), "Failed to apply window affinity protection", _TRUNCATE);
            strncpy_s(event.targetProcess, sizeof(event.targetProcess), "Self", _TRUNCATE);
            memset(event.additionalInfo, 0, sizeof(event.additionalInfo));

            event.targetPid = GetCurrentProcessId();
            event.timestamp = std::chrono::system_clock::now();

            ReportThreat(event);

            return ResultCode::SystemError;

        }
        catch (...) {
            return ResultCode::SystemError;
        }
    }

    bool ScreenAffinityProtection::IsAffinityActive() const {
        return m_affinityApplied;
    }

    void ScreenAffinityProtection::SetReapplyInterval(uint32_t intervalMs) {
        std::lock_guard<std::mutex> lock(m_windowMutex);
        m_reapplyIntervalMs = intervalMs;
    }

    void ScreenAffinityProtection::MonitoringThread() {
        // 🛡️ تغليف كامل لمحتوى الخيط لمنع الـ abort() إذا حدث خطأ غير متوقع
        try {
            while (m_running.load()) {
                m_scansPerformed++;

                try {
                    if (DetectAffinityRemoval()) {
                        ResultCode result = ApplyAffinity();

                        if (result != ResultCode::Success) {
                            ThreatEvent event;
                            event.level = ThreatLevel::High;
                            event.category = ThreatCategory::ScreenRecording;

                            strncpy_s(event.description, sizeof(event.description), "Window affinity was removed and could not be reapplied", _TRUNCATE);
                            strncpy_s(event.targetProcess, sizeof(event.targetProcess), "Self", _TRUNCATE);
                            memset(event.additionalInfo, 0, sizeof(event.additionalInfo));

                            event.targetPid = GetCurrentProcessId();
                            event.timestamp = std::chrono::system_clock::now();

                            ReportThreat(event);
                        }
                    }
                }
                catch (...) {
                    // حماية داخلية لضمان استمرار الخيط في حال فشل دورة فحص واحدة
                }

                std::this_thread::sleep_for(std::chrono::milliseconds(m_reapplyIntervalMs));
            }
        }
        catch (...) {
            // الخروج الصامت والآمن للخيط
            m_running.store(false);
        }
    }

    bool ScreenAffinityProtection::DetectAffinityRemoval() {
        try {
            HWND hwnd = GetTargetWindow();
            if (!hwnd) {
                return false;
            }

            DWORD currentAffinity = WDA_NONE;
            BOOL result = SafeGetWindowDisplayAffinity_SEH(hwnd, &currentAffinity);

            if (!result) {
                return false;
            }

            if (currentAffinity == WDA_NONE) {
                return true; // نعم، تم اكتشاف إزالة الحماية
            }

            return false;
        }
        catch (...) {
            return false;
        }
    }

    HWND ScreenAffinityProtection::GetTargetWindow() {
        std::lock_guard<std::mutex> lock(m_windowMutex);
        // نتحقق من أن النافذة ما زالت موجودة وحية
        if (m_targetWindow && IsWindow(m_targetWindow)) {
            return m_targetWindow;
        }
        return nullptr;
    }

} // namespace SecureCore