#include "WindowEnumerator.h"
#include "../../Common/SecureCoreConfig.h"
#include <windows.h> // 🛡️ ضروري جداً لدعم SEH
#include <algorithm>
#include <cctype>
#include <cstring> // من أجل strncpy_s
#include <chrono>

namespace SecureCore {

    // =========================================================================
    // 🛡️ غرف العزل الآمنة (SEH Quarantine Zones) 
    // حماية تفاعل C++ مع واجهات النوافذ لمنع انهيار النظام عند مسح نوافذ غير صالحة
    // =========================================================================

    static bool SafeGetClassName_SEH(HWND hwnd, WCHAR* buffer, int maxCount) {
        if (!hwnd || !buffer || maxCount <= 0) return false;
        __try {
            return GetClassNameW(hwnd, buffer, maxCount) > 0;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }

    static bool SafeGetWindowText_SEH(HWND hwnd, WCHAR* buffer, int maxCount) {
        if (!hwnd || !buffer || maxCount <= 0) return false;
        __try {
            return GetWindowTextW(hwnd, buffer, maxCount) > 0;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }

    static bool SafeGetWindowThreadProcessId_SEH(HWND hwnd, DWORD* pid) {
        if (!hwnd || !pid) return false;
        __try {
            return GetWindowThreadProcessId(hwnd, pid) != 0;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }

    static bool SafeGetWindowRect_SEH(HWND hwnd, RECT* rect) {
        if (!hwnd || !rect) return false;
        __try {
            return GetWindowRect(hwnd, rect) != 0;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }

    // =========================================================================

    // Thread-local storage for callback
    thread_local std::vector<WindowInfo>* WindowEnumerator::s_windowList = nullptr;

    WindowEnumerator::WindowEnumerator()
        : ProtectionModuleBase("WindowEnumerator")
        , m_running(false)
        , m_scanIntervalMs(3000) {

        m_suspiciousClasses = GetSuspiciousWindowClasses();
        m_suspiciousTitles = GetSuspiciousWindowTitles();
    }

    WindowEnumerator::~WindowEnumerator() {
        Shutdown();
    }

    ResultCode WindowEnumerator::Initialize() {
        m_suspiciousClasses = GetSuspiciousWindowClasses();
        m_suspiciousTitles = GetSuspiciousWindowTitles();
        return ResultCode::Success;
    }

    ResultCode WindowEnumerator::Start() {
        if (m_running.load()) return ResultCode::AlreadyInitialized;

        // 🛡️ درع حماية الخيط: التأكد من إغلاق أي خيط سابق لمنع الـ abort()
        try {
            if (m_monitorThread.joinable()) {
                m_monitorThread.join();
            }
        }
        catch (...) {}

        try {
            auto windows = ScanWindows();
        }
        catch (...) {}

        m_running.store(true);
        m_active.store(true);

        // 🛡️ درع حماية إنشاء الخيط
        try {
            m_monitorThread = std::thread(&WindowEnumerator::MonitoringThread, this);
        }
        catch (...) {
            m_running.store(false);
            m_active.store(false);
            return ResultCode::SystemError;
        }

        return ResultCode::Success;
    }

    ResultCode WindowEnumerator::Stop() {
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

    ResultCode WindowEnumerator::Shutdown() {
        Stop();
        std::lock_guard<std::mutex> lock(m_mutex);
        m_windowCache.clear();
        return ResultCode::Success;
    }

    void WindowEnumerator::MonitoringThread() {
        // 🛡️ الدرع الشامل لخيط المراقبة (يمنع انتحار البرنامج)
        try {
            while (m_running.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(m_scanIntervalMs));

                if (!m_running.load()) break;

                try {
                    ScanWindows();
                }
                catch (...) {
                    // ابتلاع أي خطأ عابر داخل الفحص وإكمال المراقبة
                }
            }
        }
        catch (...) {
            m_running.store(false);
        }
    }

    ThreatLevel WindowEnumerator::AnalyzeWindow(const WindowInfo& windowInfo) const {
        try {
            if (IsSuspiciousClass(windowInfo.className)) {
                return ThreatLevel::Medium;
            }

            if (IsSuspiciousTitle(windowInfo.title)) {
                return ThreatLevel::Medium;
            }

            if (HasSuspiciousAttributes(windowInfo.hwnd)) {
                return ThreatLevel::Low;
            }
        }
        catch (...) {}

        return ThreatLevel::Low;
    }

    std::vector<WindowInfo> WindowEnumerator::GetWindowsByProcess(DWORD pid) const {
        std::vector<WindowInfo> result;
        try {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& pair : m_windowCache) {
                if (pair.second.pid == pid) {
                    result.push_back(pair.second);
                }
            }
        }
        catch (...) {}
        return result;
    }

    std::vector<std::wstring> WindowEnumerator::GetSuspiciousWindowClasses() {
        return {
            L"TFormScreenCapture", L"TCaptureWindow", L"TScreenRecorder",
            L"CaptureWindowClass", L"ScreenCapture", L"Direct3DDevice",
            L"OverlayClass", L"GameOverlay", L"XSplitOverlay",
            L"OBSOverlay", L"VLC DirectX", L"RenderWindow",
            L"Direct3DWindowClass", L"GLWindow", L"UnityWndClass", L"UnrealWindow"
        };
    }

    std::vector<std::wstring> WindowEnumerator::GetSuspiciousWindowTitles() {
        return {
            L"OBS Studio", L"Streamlabs Desktop", L"Streamlabs OBS",
            L"XSplit Broadcaster", L"Bandicam - ", L"Fraps",
            L"Mirillis Action!", L"ShareX - ", L"TechSmith Camtasia",
            L"Camtasia Studio", L"Snagit Capture", L"Snagit Editor",
            L"Icecream Screen Recorder", L"Movavi Screen Recorder",
            L"ApowerREC", L"iTop Screen Recorder", L"EaseUS RecExperts",
            L"GOM Cam", L"D3DGear", L"Cheat Engine", L"x64dbg",
            L"x32dbg", L"OllyDbg", L"Process Hacker", L"Process Explorer",
            L"System-Informer", L"Wireshark", L"Fiddler Web Debugger",
            L"dnSpy", L"ILSpy", L"Ghidra", L"IDA Pro", L"Resource Hacker",
            L"Scylla", L"ReClass.NET", L"[REC]", L"Recording... - "
        };
    }

    std::vector<WindowInfo> WindowEnumerator::ScanWindows() {
        m_scansPerformed++;
        std::vector<WindowInfo> windows;

        try {
            EnumWindows(EnumWindowsCallback, reinterpret_cast<LPARAM>(&windows));

            for (auto& windowInfo : windows) {
                ThreatLevel threatLevel = AnalyzeWindow(windowInfo);

                if (threatLevel != ThreatLevel::Low) {
                    ThreatEvent event;

                    std::string sClassName(windowInfo.className.begin(), windowInfo.className.end());
                    std::string sTitle(windowInfo.title.begin(), windowInfo.title.end());

                    event.level = threatLevel;
                    event.category = ThreatCategory::ScreenRecording;

                    // 🛡️ استخدام _TRUNCATE و sizeof بدلاً من 255 لمنع طفح الذاكرة (Buffer Overflow)
                    std::string descStr = "Suspicious window detected: " + sClassName;
                    std::string infoStr = "Title: " + sTitle;

                    strncpy_s(event.description, sizeof(event.description), descStr.c_str(), _TRUNCATE);
                    strncpy_s(event.targetProcess, sizeof(event.targetProcess), sClassName.c_str(), _TRUNCATE);
                    strncpy_s(event.additionalInfo, sizeof(event.additionalInfo), infoStr.c_str(), _TRUNCATE);

                    event.targetPid = windowInfo.pid;
                    event.timestamp = std::chrono::system_clock::now();

                    ReportThreat(event);
                }
            }
        }
        catch (...) {}

        return windows;
    }

    BOOL CALLBACK WindowEnumerator::EnumWindowsCallback(HWND hwnd, LPARAM lParam) {
        auto* pWindowList = reinterpret_cast<std::vector<WindowInfo>*>(lParam);

        if (pWindowList == nullptr || !hwnd || !IsWindow(hwnd)) {
            return TRUE;
        }

        try {
            bool shouldAdd = IsWindowVisible(hwnd) != FALSE;

            if (!shouldAdd) {
                WCHAR className[256] = { 0 };
                // 🛡️ استخدام دالة القراءة الآمنة
                if (SafeGetClassName_SEH(hwnd, className, 256)) {
                    std::wstring classNameStr(className);

                    if (classNameStr.find(L"OBS") != std::wstring::npos ||
                        classNameStr.find(L"Capture") != std::wstring::npos ||
                        classNameStr.find(L"Recording") != std::wstring::npos) {
                        shouldAdd = true;
                    }
                }
            }

            if (!shouldAdd) {
                return TRUE;
            }

            WindowInfo info;
            info.hwnd = hwnd;

            WCHAR className[256] = { 0 };
            if (SafeGetClassName_SEH(hwnd, className, 256)) {
                info.className = className;
            }

            WCHAR title[256] = { 0 };
            if (SafeGetWindowText_SEH(hwnd, title, 256)) {
                info.title = title;
            }

            SafeGetWindowThreadProcessId_SEH(hwnd, &info.pid);
            info.isVisible = IsWindowVisible(hwnd) != FALSE;
            SafeGetWindowRect_SEH(hwnd, &info.rect);

            pWindowList->push_back(info);

        }
        catch (...) {}

        return TRUE;
    }

    WindowInfo WindowEnumerator::GetWindowInfo(HWND hwnd) {
        WindowInfo info;
        info.hwnd = hwnd;

        try {
            WCHAR className[256] = { 0 };
            if (SafeGetClassName_SEH(hwnd, className, 256)) {
                info.className = className;
            }

            WCHAR title[256] = { 0 };
            if (SafeGetWindowText_SEH(hwnd, title, 256)) {
                info.title = title;
            }

            SafeGetWindowThreadProcessId_SEH(hwnd, &info.pid);
            info.isVisible = IsWindowVisible(hwnd) != FALSE;
            SafeGetWindowRect_SEH(hwnd, &info.rect);
        }
        catch (...) {}

        return info;
    }

    bool WindowEnumerator::IsSuspiciousClass(const std::wstring& className) const {
        try {
            std::wstring lowerClass = className;
            std::transform(lowerClass.begin(), lowerClass.end(), lowerClass.begin(), ::towlower);

            for (const auto& pattern : m_suspiciousClasses) {
                std::wstring lowerPattern = pattern;
                std::transform(lowerPattern.begin(), lowerPattern.end(), lowerPattern.begin(), ::towlower);

                if (lowerClass.find(lowerPattern) != std::wstring::npos) {
                    return true;
                }
            }
        }
        catch (...) {}
        return false;
    }

    bool WindowEnumerator::IsSuspiciousTitle(const std::wstring& title) const {
        if (title.empty()) return false;

        try {
            std::wstring lowerTitle = title;
            std::transform(lowerTitle.begin(), lowerTitle.end(), lowerTitle.begin(), ::towlower);

            for (const auto& pattern : m_suspiciousTitles) {
                std::wstring lowerPattern = pattern;
                std::transform(lowerPattern.begin(), lowerPattern.end(), lowerPattern.begin(), ::towlower);

                if (lowerTitle.find(lowerPattern) != std::wstring::npos) {
                    return true;
                }
            }
        }
        catch (...) {}
        return false;
    }

    bool WindowEnumerator::HasSuspiciousAttributes(HWND hwnd) const {
        if (!hwnd || !IsWindow(hwnd)) return false;

        __try {
            LONG exStyle = GetWindowLong(hwnd, GWL_EXSTYLE);
            if (exStyle & WS_EX_LAYERED) return true;
            if (exStyle & WS_EX_TRANSPARENT) return true;
            if (exStyle & WS_EX_TOOLWINDOW) return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {}

        return false;
    }

} // namespace SecureCore