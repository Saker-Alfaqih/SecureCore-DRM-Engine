#include "TimeIntegrityGuard.h"
#include <cmath>
#include <wininet.h>
#include <shlobj.h> 
// للوصول لمجلدات المستخدم
#pragma comment(lib, "shell32.lib") // لربط مكتبة المسارات
#pragma comment(lib, "wininet.lib")

// تعريفات ضرورية لدوال النظام
typedef NTSTATUS(WINAPI* PNtQuerySystemInformation)(
    SYSTEM_INFORMATION_CLASS SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
    );

typedef struct _KSYSTEM_TIME_INFORMATION {
    LARGE_INTEGER KeBootTime;
    LARGE_INTEGER KeSystemTime;
    LARGE_INTEGER ExpTimeZoneBias;
} KSYSTEM_TIME_INFORMATION, * PKSYSTEM_TIME_INFORMATION;

namespace SecureCore {

    TimeIntegrityGuard::TimeIntegrityGuard() : ProtectionModuleBase("TimeIntegrityGuard"), m_isRunning(false) {}

    TimeIntegrityGuard::~TimeIntegrityGuard() {
        Shutdown();
    }

    ResultCode TimeIntegrityGuard::Initialize() {
        return ResultCode::Success;
    }

    ResultCode TimeIntegrityGuard::Start() {
        if (m_isRunning.load()) return ResultCode::Success;

        try {
            // 1. أخذ المرساة الزمنية
            m_startupTicks = GetTickCount64();
            FILETIME currentFt;
            GetSystemTimeAsFileTime(&currentFt);
            ULARGE_INTEGER nowTime;
            nowTime.LowPart = currentFt.dwLowDateTime;
            nowTime.HighPart = currentFt.dwHighDateTime;
            m_startupTime = nowTime.QuadPart;

            // 🚨 2. الفحص الفوري قبل التشغيل (الحالة الأولى)
            if (IsTimeFlowBroken()) {
                try {
                    ThreatEvent event;
                    memset(&event, 0, sizeof(ThreatEvent)); // تصفير آمن للذاكرة
                    event.level = ThreatLevel::Critical;
                    event.category = ThreatCategory::Debugging;
                    if (m_threatCallback) m_threatCallback(event);
                }
                catch (...) {} // ابتلع الخطأ إذا فشل الإرسال لـ C#

                return ResultCode::SystemError; // نمنع التشغيل
            }

            m_isRunning.store(true);

            // 🛡️ تشغيل الخيط محمي بـ try-catch لمنع الانهيار
            m_monitorThread = std::thread([this]() {
                try {
                    this->MonitorLoop();
                }
                catch (...) {
                    this->m_isRunning.store(false);
                }
                });
        }
        catch (...) {
            m_isRunning.store(false);
            return ResultCode::SystemError;
        }

        return ResultCode::Success;
    }

    bool TimeIntegrityGuard::IsTimeFlowBroken() {
        try {
            FILETIME currentFt;
            GetSystemTimeAsFileTime(&currentFt);
            ULARGE_INTEGER nowTime;
            nowTime.LowPart = currentFt.dwLowDateTime;
            nowTime.HighPart = currentFt.dwHighDateTime;

            // 💡 دالة داخلية سريعة لفحص أي ملف أو مجلد
            auto checkFutureFile = [&](LPCWSTR path) {
                // 🛡️ حماية SEH لدوال نظام الويندوز
                __try {
                    WIN32_FILE_ATTRIBUTE_DATA fileInfo;
                    if (GetFileAttributesExW(path, GetFileExInfoStandard, &fileInfo)) {
                        ULARGE_INTEGER fileTimeW, fileTimeC;

                        fileTimeW.LowPart = fileInfo.ftLastWriteTime.dwLowDateTime;
                        fileTimeW.HighPart = fileInfo.ftLastWriteTime.dwHighDateTime;

                        fileTimeC.LowPart = fileInfo.ftCreationTime.dwLowDateTime;
                        fileTimeC.HighPart = fileInfo.ftCreationTime.dwHighDateTime;

                        ULONGLONG margin = 6000000000LL;

                        if (fileTimeW.QuadPart > (nowTime.QuadPart + margin)) return true;
                        if (fileTimeC.QuadPart > (nowTime.QuadPart + margin)) return true;
                    }
                }
                __except (EXCEPTION_EXECUTE_HANDLER) {
                    return false; // إذا كان الملف محمياً أو المسار تالفاً، نمر بأمان
                }
                return false;
                };

            WCHAR tempPath[MAX_PATH];
            if (GetTempPathW(MAX_PATH, tempPath)) {
                if (checkFutureFile(tempPath)) return true;
            }

            WCHAR appDataPath[MAX_PATH];
            if (SUCCEEDED(SHGetFolderPathW(NULL, CSIDL_LOCAL_APPDATA, NULL, 0, appDataPath))) {
                if (checkFutureFile(appDataPath)) return true;
            }

            WCHAR modulePath[MAX_PATH];
            if (GetModuleFileNameW(NULL, modulePath, MAX_PATH)) {
                if (checkFutureFile(modulePath)) return true;
            }

            ULARGE_INTEGER lastShutdown;
            if (GetLastShutdownTime(&lastShutdown)) {
                if (lastShutdown.QuadPart > (nowTime.QuadPart + 6000000000LL)) {
                    return true;
                }
            }
        }
        catch (...) {
            return false;
        }

        return false;
    }

    void TimeIntegrityGuard::MonitorLoop() {
        while (m_isRunning.load()) {

            // 🛡️ درع داخلي لحماية دورة الفحص
            try {
                ULONGLONG currentTicks = GetTickCount64();
                FILETIME currentFt;
                GetSystemTimeAsFileTime(&currentFt);
                ULARGE_INTEGER nowTime;
                nowTime.LowPart = currentFt.dwLowDateTime;
                nowTime.HighPart = currentFt.dwHighDateTime;
                ULONGLONG currentTime = nowTime.QuadPart;

                long long elapsedRealSeconds = (currentTicks - m_startupTicks) / 1000;
                long long elapsedFakeSeconds = (currentTime - m_startupTime) / 10000000LL;
                long long timeDifference = std::abs(elapsedRealSeconds - elapsedFakeSeconds);

                bool triggered = false;

                if (timeDifference > 10) {
                    triggered = true;
                }
                else if (IsTimeFlowBroken()) {
                    triggered = true;
                }

                if (triggered) {
                    ThreatEvent event;
                    memset(&event, 0, sizeof(ThreatEvent));
                    event.level = ThreatLevel::Critical;
                    event.category = ThreatCategory::Debugging;
                    if (m_threatCallback) m_threatCallback(event);
                    break;
                }
            }
            catch (...) {}

            // 🛡️ نوم متجاوب ومحمي
            try {
                for (int i = 0; i < 5 && m_isRunning.load(); ++i) {
                    std::this_thread::sleep_for(std::chrono::seconds(1));
                }
            }
            catch (...) {
                break;
            }
        }
    }

    ResultCode TimeIntegrityGuard::Stop() {
        if (!m_isRunning.load()) return ResultCode::Success;

        m_isRunning.store(false);

        // 🛡️ إغلاق الخيط بسلام ومنع خطأ std::abort
        try {
            if (m_monitorThread.joinable()) {
                m_monitorThread.join();
            }
        }
        catch (...) {
            try { m_monitorThread.detach(); }
            catch (...) {}
        }

        return ResultCode::Success;
    }

    ResultCode TimeIntegrityGuard::Shutdown() {
        return Stop();
    }

    void TimeIntegrityGuard::SetThreatCallback(ThreatCallback callback) {
        m_threatCallback = callback;
    }

    // =========================================================
    // 🛡️ حماية عمليات النظام باستخدام __try / __except
    // =========================================================

    bool TimeIntegrityGuard::GetLastShutdownTime(ULARGE_INTEGER* shutdownTime) {
        if (!shutdownTime) return false;

        __try {
            HKEY hKey;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Windows", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
                DWORD type;
                DWORD size = sizeof(ULARGE_INTEGER);
                if (RegQueryValueExW(hKey, L"ShutdownTime", NULL, &type, (LPBYTE)shutdownTime, &size) == ERROR_SUCCESS) {
                    RegCloseKey(hKey);
                    return true;
                }
                RegCloseKey(hKey);
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            // تجاهل أخطاء صلاحيات الريجستري (Access Denied) للويندوز
        }
        return false;
    }

    ULONGLONG TimeIntegrityGuard::TimeToUInt64(const SYSTEMTIME& st) {
        FILETIME ft;
        SystemTimeToFileTime(&st, &ft);
        ULARGE_INTEGER ul;
        ul.LowPart = ft.dwLowDateTime;
        ul.HighPart = ft.dwHighDateTime;
        return ul.QuadPart;
    }

    bool TimeIntegrityGuard::IsInternetTimeTampered() {
        HINTERNET hInternet = NULL;
        HINTERNET hConnect = NULL;
        bool isTampered = false;

        // 🛡️ حماية اتصالات الشبكة من التسبب بانهيار عند انقطاع الإنترنت المفاجئ
        __try {
            hInternet = InternetOpenA("TimeChecker", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
            if (hInternet) {
                hConnect = InternetOpenUrlA(hInternet, "http://www.google.com", NULL, 0, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);
                if (hConnect) {
                    char dateBuffer[256];
                    DWORD bufferLen = sizeof(dateBuffer);
                    DWORD index = 0;

                    if (HttpQueryInfoA(hConnect, HTTP_QUERY_DATE, dateBuffer, &bufferLen, &index)) {
                        SYSTEMTIME serverTime, localTime;

                        if (InternetTimeToSystemTimeA(dateBuffer, &serverTime, 0)) {
                            GetSystemTime(&localTime);

                            ULONGLONG serverTicks = TimeToUInt64(serverTime);
                            ULONGLONG localTicks = TimeToUInt64(localTime);

                            long long diff = (long long)serverTicks - (long long)localTicks;
                            long long absDiff = std::abs(diff);

                            long long threshold = 120 * 10000000LL; // ساعتين كحد أقصى

                            if (absDiff > threshold) {
                                isTampered = true;
                            }
                        }
                    }
                }
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            isTampered = false;
        }

        // 🧹 تنظيف الذاكرة (إغلاق الروابط) بعد الفحص بأمان
        if (hConnect) InternetCloseHandle(hConnect);
        if (hInternet) InternetCloseHandle(hInternet);

        return isTampered;
    }

}