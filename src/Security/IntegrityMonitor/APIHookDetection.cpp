#include "APIHookDetection.h"
#include "IATIntegrityCheck.h"
#include "../../Common/SecureCoreConfig.h"
#include <windows.h> // 🛡️ ضروري جداً لضمان عمل SEH (__try/__except)
#include <psapi.h>
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <cstdint> // لضمان وجود uint64_t
#include <cstring> // من أجل strncpy_s
#include <chrono>

#pragma comment(lib, "psapi.lib")

namespace SecureCore {

    // =========================================================================
    // 🛡️ غرف العزل الآمنة (SEH Quarantine Zones) 
    // =========================================================================

    // قراءة مسار الملف بأمان
    static bool SafeGetModuleFileName_SEH(HANDLE hProcess, HMODULE hMod, WCHAR* pathBuf, DWORD pathSizeChars) {
        __try {
            if (GetModuleFileNameExW(hProcess, hMod, pathBuf, pathSizeChars)) {
                return true;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
        return false;
    }

    // استخراج عنوان الدالة بأمان (يمنع انهيار النظام عند فحص موديولات C#)
    static void* SafeGetProcAddress_SEH(HMODULE hMod, const char* funcName) {
        void* addr = nullptr;
        __try {
            addr = reinterpret_cast<void*>(GetProcAddress(hMod, funcName));
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            addr = nullptr;
        }
        return addr;
    }

    // دالة مساعدة لقراءة الذاكرة بأمان
    static bool SafeReadMemory(void* address, BYTE* buffer, size_t size) {
        if (!address || !buffer) return false;
        __try {
            BYTE* src = static_cast<BYTE*>(address);
            for (size_t i = 0; i < size; i++) {
                buffer[i] = src[i];
            }
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }

    // دالة مساعدة لقراءة الذاكرة (للبطاقات الكبيرة)
    static bool SafeReadBuffer(void* src, void* dest, size_t size) {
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

    APIHookDetection::APIHookDetection()
        : ProtectionModuleBase("APIHookDetection") {
    }

    APIHookDetection::~APIHookDetection() {
        Shutdown();
    }

    ResultCode APIHookDetection::Initialize() {
        return ResultCode::Success;
    }

    ResultCode APIHookDetection::Start() {
        try {
            auto hooks = ScanForHooks();
        }
        catch (...) {}

        m_active.store(true);
        return ResultCode::Success;
    }

    ResultCode APIHookDetection::Stop() {
        m_active.store(false);
        return ResultCode::Success;
    }

    ResultCode APIHookDetection::Shutdown() {
        Stop();
        std::lock_guard<std::mutex> lock(m_mutex);
        m_functionSnapshots.clear();
        return ResultCode::Success;
    }

    std::vector<ThreatEvent> APIHookDetection::ScanForHooks() {
        m_scansPerformed++;
        std::vector<ThreatEvent> detectedHooks;

        try {
            HMODULE hModules[1024];
            DWORD cbNeeded;

            if (EnumProcessModules(GetCurrentProcess(), hModules, sizeof(hModules), &cbNeeded)) {
                DWORD moduleCount = cbNeeded / sizeof(HMODULE);

                for (DWORD i = 0; i < moduleCount; i++) {
                    // 🛑 استخدام catch(...) بدلاً من std::exception لامتصاص صدمات ويندوز
                    try {
                        auto hooks = ScanModule(hModules[i]);
                        detectedHooks.insert(detectedHooks.end(), hooks.begin(), hooks.end());
                    }
                    catch (...) {
                        // تخطي هذا الموديول المحمي وإكمال الفحص بأمان
                        continue;
                    }
                }
            }
        }
        catch (...) {}

        return detectedHooks;
    }

    bool APIHookDetection::IsFunctionHooked(void* functionAddress, const std::string& functionName) {
        if (!functionAddress) return false;

        try {
            bool hasHook = HasHookPattern(functionAddress, 16);

            if (hasHook) {
                ThreatEvent event;
                event.level = ThreatLevel::Low;
                event.category = ThreatCategory::APIHooking;

                std::string descStr = "Inline API hook detected: " + functionName;
                strncpy_s(event.description, sizeof(event.description), descStr.c_str(), _TRUNCATE);

                event.timestamp = std::chrono::system_clock::now();

                std::string hookInfo = GetHookInfo(functionAddress);
                strncpy_s(event.additionalInfo, sizeof(event.additionalInfo), hookInfo.c_str(), _TRUNCATE);

                ReportThreat(event);
            }
            return hasHook;
        }
        catch (...) {
            return false;
        }
    }

    std::string APIHookDetection::GetHookInfo(void* functionAddress) const {
        if (!functionAddress) return "Invalid address";

        BYTE bytes[16] = { 0 };

        if (SafeReadMemory(functionAddress, bytes, 16)) {
            return AnalyzeHookPattern(functionAddress, bytes, 16);
        }
        else {
            return "Access violation while reading function bytes";
        }
    }

    std::vector<ThreatEvent> APIHookDetection::ScanModule(HMODULE moduleHandle) {
        std::vector<ThreatEvent> hooks;

        if (!moduleHandle) return hooks;

        // 🛡️ استخدام الدالة الآمنة لقراءة اسم الموديول
        WCHAR modulePath[MAX_PATH] = { 0 };
        if (!SafeGetModuleFileName_SEH(GetCurrentProcess(), moduleHandle, modulePath, MAX_PATH)) {
            return hooks; // تخطي الملف إذا رفض النظام إعطاء المسار (خاصية C#)
        }

        std::wstring wPath(modulePath);
        std::string moduleName(wPath.begin(), wPath.end());

        // تنظيف مسار الملف للحصول على الاسم فقط ليكون التقرير مقروءاً
        size_t lastSlash = moduleName.find_last_of("\\/");
        if (lastSlash != std::string::npos) {
            moduleName = moduleName.substr(lastSlash + 1);
        }

        auto criticalAPIs = IATIntegrityCheck::GetCriticalAPIs();

        // 🛠️ تم إصلاح الحلقة التكرارية (Loop) لتصبح منطقية ونظيفة
        for (const auto& apiName : criticalAPIs) {
            try {
                // 🛡️ البحث عن عنوان الدالة بأمان تام داخل الموديول
                void* functionAddress = SafeGetProcAddress_SEH(moduleHandle, apiName.c_str());

                if (functionAddress) {
                    if (IsFunctionHooked(functionAddress, apiName)) {
                        ThreatEvent event;
                        event.level = ThreatLevel::High;
                        event.category = ThreatCategory::APIHooking;

                        std::string descStr = "Inline hook detected: " + apiName;
                        strncpy_s(event.description, sizeof(event.description), descStr.c_str(), _TRUNCATE);
                        strncpy_s(event.targetProcess, sizeof(event.targetProcess), moduleName.c_str(), _TRUNCATE);

                        event.targetPid = GetCurrentProcessId();
                        event.timestamp = std::chrono::system_clock::now();

                        std::string hookInfo = GetHookInfo(functionAddress);
                        strncpy_s(event.additionalInfo, sizeof(event.additionalInfo), hookInfo.c_str(), _TRUNCATE);

                        hooks.push_back(event);
                    }
                }
            }
            catch (...) {
                continue;
            }
        }

        return hooks;
    }

    bool APIHookDetection::HasHookPattern(void* address, size_t bytesToCheck) const {
        if (!address || bytesToCheck == 0) return false;

        __try {
            BYTE* pCode = reinterpret_cast<BYTE*>(address);

            if (pCode[0] == 0xE9) return true;
            if (pCode[0] == 0xEB) return true;
            if (pCode[0] == 0x68 && pCode[5] == 0xC3) return true;
            if (pCode[0] == 0xB8 && pCode[5] == 0xFF && pCode[6] == 0xE0) return true;
  
            if (pCode[0] == 0x90 && pCode[1] == 0x90 && pCode[2] == 0x90 &&
                pCode[3] == 0x90 && pCode[4] == 0x90) {
                if (pCode[5] == 0xE9 || pCode[5] == 0xEB) return true;
            }
            if (pCode[0] == 0xB9) return true;
            if (pCode[0] == 0x8B && pCode[1] == 0xFF) {
                if (pCode[2] == 0xE9 || pCode[2] == 0xEB) return true;
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }

        return false;
    }

    std::string APIHookDetection::AnalyzeHookPattern(void* address, const BYTE* bytes, size_t count) const {
        if (!bytes || count == 0) return "No data";

        try {
            std::ostringstream oss;

            if (bytes[0] == 0xE9) {
                int32_t offset = *reinterpret_cast<const int32_t*>(&bytes[1]);
                uintptr_t target = reinterpret_cast<uintptr_t>(address) + 5 + offset;
                oss << "JMP relative to 0x" << std::hex << static_cast<uint64_t>(target);
                return oss.str();
            }

            if (bytes[0] == 0xEB) {
                int8_t offset = static_cast<int8_t>(bytes[1]);
                uintptr_t target = reinterpret_cast<uintptr_t>(address) + 2 + offset;
                oss << "JMP short to 0x" << std::hex << static_cast<uint64_t>(target);
                return oss.str();
            }

            if (bytes[0] == 0x68 && bytes[5] == 0xC3) {
                uint32_t rawTarget = *reinterpret_cast<const uint32_t*>(&bytes[1]);
                oss << "PUSH/RET to 0x" << std::hex << rawTarget;
                return oss.str();
            }

            if (bytes[0] == 0xB8 && bytes[5] == 0xFF && bytes[6] == 0xE0) {
                uint32_t rawTarget = *reinterpret_cast<const uint32_t*>(&bytes[1]);
                oss << "MOV/JMP to 0x" << std::hex << rawTarget;
                return oss.str();
            }

            if (bytes[0] == 0xE8) {
                int32_t offset = *reinterpret_cast<const int32_t*>(&bytes[1]);
                uintptr_t target = reinterpret_cast<uintptr_t>(address) + 5 + offset;
                oss << "CALL to 0x" << std::hex << static_cast<uint64_t>(target);
                return oss.str();
            }

            oss << "Unknown pattern: ";
            for (size_t i = 0; i < (std::min)(count, static_cast<size_t>(8)); i++) {
                oss << std::hex << std::setw(2) << std::setfill('0')
                    << static_cast<int>(bytes[i]) << " ";
            }

            return oss.str();
        }
        catch (...) {
            return "Pattern analysis error";
        }
    }

    bool APIHookDetection::CreateFunctionSnapshot(HMODULE moduleHandle, const std::string& functionName) {
        try {
            // 🛡️ استخراج العنوان بأمان
            void* functionAddress = SafeGetProcAddress_SEH(moduleHandle, functionName.c_str());

            if (!functionAddress) return false;

            BYTE codeBuffer[32];
            if (!SafeReadBuffer(functionAddress, codeBuffer, 32)) return false;

            FunctionSnapshot snapshot;
            snapshot.functionName = functionName;

            WCHAR modulePath[MAX_PATH] = { 0 };
            if (SafeGetModuleFileName_SEH(GetCurrentProcess(), moduleHandle, modulePath, MAX_PATH)) {
                std::wstring wPath(modulePath);
                std::string fullPath(wPath.begin(), wPath.end());

                size_t lastSlash = fullPath.find_last_of("\\/");
                if (lastSlash != std::string::npos) {
                    snapshot.moduleName = fullPath.substr(lastSlash + 1);
                }
                else {
                    snapshot.moduleName = fullPath;
                }
            }
            else {
                snapshot.moduleName = "Unknown";
            }

            for (int i = 0; i < 32; i++) {
                snapshot.originalBytes.push_back(codeBuffer[i]);
            }

            {
                std::lock_guard<std::mutex> lock(m_mutex);
                std::string key = snapshot.moduleName + "::" + snapshot.functionName;
                m_functionSnapshots[key] = snapshot;
            }

            return true;
        }
        catch (...) {
            return false;
        }
    }

} // namespace SecureCore