#pragma once

#include "../../Common/IProtectionModule.h"
#include "../../Common/SecureCoreTypes.h"
#include <windows.h>
#include <vector>
#include <unordered_map>
#include <thread>  // <--- تمت الإضافة للمراقبة
#include <atomic>  // <--- تمت الإضافة للمراقبة
#include <mutex>

namespace SecureCore {

    /**
     * @brief Window enumeration and analysis engine
     * * This module enumerates all windows on the desktop and analyzes
     * them for suspicious capture-related behavior.
     */
    class WindowEnumerator : public ProtectionModuleBase {
    public:
        WindowEnumerator();
        virtual ~WindowEnumerator();

        // IProtectionModule interface
        ResultCode Initialize() override;
        ResultCode Start() override;
        ResultCode Stop() override;
        ResultCode Shutdown() override;

        /**
         * @brief Perform a single window scan
         * @return Vector of detected windows
         */
        std::vector<WindowInfo> ScanWindows();

        /**
         * @brief Analyze a window for suspicious behavior
         * @param windowInfo Window information to analyze
         * @return Threat level if suspicious, ThreatLevel::Low otherwise
         */
        ThreatLevel AnalyzeWindow(const WindowInfo& windowInfo) const;

        /**
         * @brief Get windows owned by a specific process
         * @param pid Process ID
         * @return Vector of windows owned by the process
         */
        std::vector<WindowInfo> GetWindowsByProcess(DWORD pid) const;

        /**
         * @brief Get known suspicious window class names
         * @return Vector of class names
         */
        static std::vector<std::wstring> GetSuspiciousWindowClasses();

        /**
         * @brief Get known suspicious window titles
         * @return Vector of title patterns
         */
        static std::vector<std::wstring> GetSuspiciousWindowTitles();

    private:
        /**
         * @brief Thread function for continuous monitoring
         */
        void MonitoringThread(); // <--- الدالة الجديدة للمراقبة الخلفية

        /**
         * @brief Callback for EnumWindows
         */
        static BOOL CALLBACK EnumWindowsCallback(HWND hwnd, LPARAM lParam);

        /**
         * @brief Get detailed information for a window
         * @param hwnd Window handle
         * @return WindowInfo structure
         */
        WindowInfo GetWindowInfo(HWND hwnd);

        /**
         * @brief Check if window class is suspicious
         * @param className Window class name
         * @return true if suspicious, false otherwise
         */
        bool IsSuspiciousClass(const std::wstring& className) const;

        /**
         * @brief Check if window title is suspicious
         * @param title Window title
         * @return true if suspicious, false otherwise
         */
        bool IsSuspiciousTitle(const std::wstring& title) const;

        /**
         * @brief Check if window has suspicious attributes
         * @param hwnd Window handle
         * @return true if suspicious, false otherwise
         */
        bool HasSuspiciousAttributes(HWND hwnd) const;

    private:
        mutable std::mutex m_mutex;
        std::unordered_map<HWND, WindowInfo> m_windowCache;
        std::vector<std::wstring> m_suspiciousClasses;
        std::vector<std::wstring> m_suspiciousTitles;

        // متغيرات المراقبة الخلفية الجديدة
        std::thread m_monitorThread;
        std::atomic<bool> m_running;
        uint32_t m_scanIntervalMs;

        // Thread-local storage for callback
        thread_local static std::vector<WindowInfo>* s_windowList;
    };

} // namespace SecureCore