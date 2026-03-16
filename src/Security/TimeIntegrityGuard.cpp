#include "time.h" 
#include <windows.h> 
#include <winternl.h> 
#include <cmath> 
#include <string> 
#include <wininet.h> 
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
// هذا السطر يخبر المترجم بربط مكتبة WinINet تلقائياً 
#pragma comment(lib, "wininet.lib") 

namespace SecureCore {

        // دالة مساعدة لقراءة الوقت من الريجستري 
        bool GetLastShutdownTime(ULARGE_INTEGER* shutdownTime) {
            HKEY hKey;
            // هذا المسار يحتوي على معلومات النظام الحساسة 
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Windows", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
                DWORD type;
                DWORD size = sizeof(ULARGE_INTEGER); // 64-bit time 

                // القيمة مخزنة كـ Binary 
                if (RegQueryValueExW(hKey, L"ShutdownTime", NULL, &type, (LPBYTE)shutdownTime, &size) == ERROR_SUCCESS) {
                    RegCloseKey(hKey);
                    return true;
                }
                RegCloseKey(hKey);
            }
            RegCloseKey(hKey);
            return false;
        }
        // دالة مساعدة لتحويل SYSTEMTIME إلى رقم 64-بت للمقارنة 
        ULONGLONG TimeToUInt64(const SYSTEMTIME& st) {
            FILETIME ft;
            SystemTimeToFileTime(&st, &ft);
            ULARGE_INTEGER ul;
            ul.LowPart = ft.dwLowDateTime;
            ul.HighPart = ft.dwHighDateTime;
            return ul.QuadPart;
        }
        // الدالة الرئيسية لفحص الوقت من الإنترنت 
        bool IsInternetTimeTampered() {
            HINTERNET hInternet = InternetOpenA("TimeChecker", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
            if (!hInternet) return false; // فشل في فتح الاتصال (ربما لا يوجد إنترنت) 

            // نستخدم Google كمصدر موثوق للوقت 
            // INTERNET_FLAG_RELOAD: يجبره على جلب البيانات من السيرفر وليس من الكاش 
            HINTERNET hConnect = InternetOpenUrlA(hInternet, "http://www.google.com", NULL, 0, INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, 0);

            if (!hConnect) {
                InternetCloseHandle(hInternet);
                return false; // فشل الاتصال بالسيرفر 
            }

            char dateBuffer[256];
            DWORD bufferLen = sizeof(dateBuffer);
            DWORD index = 0;

            // طلب معلومة "Date" من الهيدر (HTTP Header) 
            if (HttpQueryInfoA(hConnect, HTTP_QUERY_DATE, dateBuffer, &bufferLen, &index)) {
                SYSTEMTIME serverTime, localTime;

                // تحويل النص (مثل "Sun, 15 Feb 2026...") إلى وقت نظام 
                if (InternetTimeToSystemTimeA(dateBuffer, &serverTime, 0)) {

                    // جلب وقت الجهاز الحالي (UTC) للمقارنة 
                    GetSystemTime(&localTime);

                    ULONGLONG serverTicks = TimeToUInt64(serverTime);
                    ULONGLONG localTicks = TimeToUInt64(localTime);

                    // حساب الفرق (القيمة المطلقة) 
                    // ملاحظة: التعامل مع unsigned long long يحتاج حذر عند الطرح 
                    long long diff = (long long)serverTicks - (long long)localTicks;
                    long long absDiff = std::abs(diff);

                    // 10000000 Ticks = 1 ثانية 
                    // سنسمح بفرق دقيقتين (120 ثانية) لاختلاف التوقيت الشبكي البسيط 
                    long long threshold = 120 * 10000000LL;

                    InternetCloseHandle(hConnect);
                    InternetCloseHandle(hInternet);

                    if (absDiff > threshold) {
                        // الفرق كبير جداً! هناك تلاعب 
                        return true;

                    }

                    // الوقت سليم 
                    return false;
                }
            }

            InternetCloseHandle(hConnect);
            InternetCloseHandle(hInternet);
            return false; // لم نتمكن من التحقق (فشل قراءة التاريخ) 
        }
        bool IsTimeFlowBroken() {
            FILETIME currentFt;
            ULARGE_INTEGER nowTime;
            GetSystemTimeAsFileTime(&currentFt);
            nowTime.LowPart = currentFt.dwLowDateTime;
            nowTime.HighPart = currentFt.dwHighDateTime;
            // ========================================================= 
            // المستوى الأول: فحص عداد المعالج (للأمان الإضافي) 
            // ========================================================= 
            ULONGLONG hardwareUptime = GetTickCount64();

            // سنحتفظ بمنطقك القديم كخط دفاع أول، لكنه ليس الأساسي الآن 
            HMODULE hNtDll = LoadLibrary("ntdll.dll");
            if (hNtDll) {
                PNtQuerySystemInformation NtQuerySystemInformation =
                    (PNtQuerySystemInformation)GetProcAddress(hNtDll, "NtQuerySystemInformation");

                if (NtQuerySystemInformation) {
                    KSYSTEM_TIME_INFORMATION timeInfo;
                    ULONG retLength = 0;
                    // SystemTimeOfDayInformation = 3 
                    if (NtQuerySystemInformation((SYSTEM_INFORMATION_CLASS)3, &timeInfo, sizeof(timeInfo), &retLength) == 0) {
                        ULONGLONG kernelDiff = timeInfo.KeSystemTime.QuadPart - timeInfo.KeBootTime.QuadPart;
                        ULONGLONG kernelUptimeMs = kernelDiff / 10000;
                        long long diff = std::abs((long long)hardwareUptime - (long long)kernelUptimeMs);

                        // إذا كان الفرق هائلاً جداً (أكثر من 10 دقائق)، فهذا تلاعب فاضح 
                        if (diff > 600000) {
                            FreeLibrary(hNtDll);
                            return true;
                        }
                    }
                }
                FreeLibrary(hNtDll);
            }

            // ========================================================= 
            // المستوى الثاني (القاتل): فحص ملفات من المستقبل 
            // هذا هو الكود الذي سيمسك المستخدم حتى لو عدل الويندوز نفسه 
            // ========================================================= 

            // سنفحص ملف سجل النظام لأنه يتحدث باستمرار 
            // System.evtx 
            LPCWSTR targetFile = L"C:\\Windows\\System32\\winevt\\Logs\\System.evtx";

            WIN32_FILE_ATTRIBUTE_DATA fileInfo;

            // محاولة جلب معلومات الملف 
            if (GetFileAttributesExW(targetFile, GetFileExInfoStandard, &fileInfo)) {

                // 1. جلب الوقت الحالي للنظام (الذي زوره المستخدم) 
                FILETIME currentFt;
                GetSystemTimeAsFileTime(&currentFt);

                ULARGE_INTEGER nowTime, fileTime;

                nowTime.LowPart = currentFt.dwLowDateTime;
                nowTime.HighPart = currentFt.dwHighDateTime;

                fileTime.LowPart = fileInfo.ftLastWriteTime.dwLowDateTime;
                fileTime.HighPart = fileInfo.ftLastWriteTime.dwHighDateTime;

                // المعادلة: 
                // إذا كان (تاريخ تعديل الملف) > (الوقت الحالي) 
                // فهذا يعني أن الملف "قادم من المستقبل"، إذن المستخدم عاد بالزمن للوراء! 

                // نضيف هامش خطأ بسيط (مثلاً دقيقة واحدة) لتجنب فروقات التوقيت البسيطة 
                // 1 دقيقة = 600,000,000 Ticks (بوحدة 100 نانو ثانية) 
                // للسهولة، سنقارن مباشرة: هل الملف أحدث من الآن؟ 

                if (fileTime.QuadPart > (nowTime.QuadPart + 10000000)) { // +1 ثانية هامش 
                    return true; // تلاعب مؤكد 100% 
                }
            }
            else {
                // إذا لم نستطع قراءة ملف النظام، نجرب مجلد الويندوز نفسه كبديل 
                if (GetFileAttributesExW(L"C:\\Windows", GetFileExInfoStandard, &fileInfo)) {
                    FILETIME currentFt;
                    GetSystemTimeAsFileTime(&currentFt);
                    ULARGE_INTEGER nowTime, fileTime;
                    nowTime.LowPart = currentFt.dwLowDateTime;
                    nowTime.HighPart = currentFt.dwHighDateTime;
                    fileTime.LowPart = fileInfo.ftLastWriteTime.dwLowDateTime;
                    fileTime.HighPart = fileInfo.ftLastWriteTime.dwHighDateTime;

                    if (fileTime.QuadPart > nowTime.QuadPart) {
                        return true;
                    }
                }

            }
            // ======================================================== = 
            // 3. الفخ الثالث (الجديد): فحص سجل الإغلاق في الريجستري 
            // ========================================================= 
            ULARGE_INTEGER lastShutdown;
            if (GetLastShutdownTime(&lastShutdown)) {
                // إذا كان آخر وقت إغلاق للجهاز هو "غداً" أو "العام القادم" 
                // وأنت تشغله "اليوم" (حسب التاريخ المزور) 
                // فهذا مستحيل فيزيائياً 
                if (lastShutdown.QuadPart > (nowTime.QuadPart + 600000000)) {
                    return true; // تلاعب: الجهاز تم إغلاقه في المستقبل! 
                }
            }
            // ======================================================== = 
             // 4. الفخ الرابع (الجديد): فحص الوقت من موقع خارجي 
             // ========================================================= 

            if (IsInternetTimeTampered()) {
                return true;
            }
            return false; // النظام سليم 
        }
    
}