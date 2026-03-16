#include "ModuleInspector.h"
#include "../../Common/SecureCoreConfig.h"
#include <windows.h> // 🛡️ ضروري جداً لضمان عمل SEH (__try/__except)
#include <psapi.h>
#include <algorithm>
#include <cctype>
#include <cstring> // من أجل strncpy_s
#include <chrono>

#pragma comment(lib, "psapi.lib")

namespace SecureCore {

    // =========================================================================
    // 🛡️ غرف العزل الآمنة (SEH Quarantine Zones) 
    // =========================================================================

    static bool SafeGetModuleInfo_SEH(HANDLE hProcess, HMODULE hMod, WCHAR* pathBuf, DWORD pathSizeChars, MODULEINFO* pMi) {
        __try {
            // محاولة القراءة. إذا كان الملف محمياً (مثل ملفات .NET الوهمية)، سيتم الرفض
            if (GetModuleFileNameExW(hProcess, hMod, pathBuf, pathSizeChars)) {
                if (GetModuleInformation(hProcess, hMod, pMi, sizeof(MODULEINFO))) {
                    return true;
                }
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            // ابتلاع الخطأ بصمت
            return false;
        }
        return false;
    }

    // =========================================================================

    ModuleInspector::ModuleInspector()
        : ProtectionModuleBase("ModuleInspector") {
        m_suspiciousModules = GetSuspiciousModules();
        m_captureModules = GetCaptureModules();
    }

    ModuleInspector::~ModuleInspector() {
        Shutdown();
    }

    ResultCode ModuleInspector::Initialize() {
        m_suspiciousModules = GetSuspiciousModules();
        m_captureModules = GetCaptureModules();
        return ResultCode::Success;
    }

    ResultCode ModuleInspector::Start() {
        m_active.store(true);
        return ResultCode::Success;
    }

    ResultCode ModuleInspector::Stop() {
        m_active.store(false);
        return ResultCode::Success;
    }

    ResultCode ModuleInspector::Shutdown() {
        Stop();
        std::lock_guard<std::mutex> lock(m_mutex);
        m_moduleCache.clear();
        return ResultCode::Success;
    }

    std::vector<ModuleInfo> ModuleInspector::InspectProcess(DWORD pid) {
        m_scansPerformed++;
        std::vector<ModuleInfo> modules;

        try {
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                auto it = m_moduleCache.find(pid);
                if (it != m_moduleCache.end()) {
                    return it->second;
                }
            }

            auto hModules = EnumerateModules(pid);

            for (HMODULE hModule : hModules) {
                // 🛑 استبدال catch(std::exception) بـ catch(...) للحماية الشاملة
                try {
                    ModuleInfo info = GetModuleInfo(hModule, pid);

                    // 🛡️ تخطي الملفات التي لم نتمكن من قراءتها (الملفات المحمية)
                    if (info.path.empty()) {
                        continue;
                    }

                    ThreatLevel threatLevel = IsSuspiciousModule(info);

                    if (threatLevel != ThreatLevel::Low) {
                        ThreatEvent event;
                        std::string sClassName(info.name.begin(), info.name.end());
                        std::string sPath(info.path.begin(), info.path.end());

                        event.level = threatLevel;
                        event.category = ThreatCategory::DLLInjection;

                        // 🛡️ النسخ الآمن باستخدام الحجم الصحيح و _TRUNCATE لمنع الانهيار
                        strncpy_s(event.description, sizeof(event.description), ("Suspicious module detected: " + sClassName).c_str(), _TRUNCATE);
                        strncpy_s(event.targetProcess, sizeof(event.targetProcess), sClassName.c_str(), _TRUNCATE);
                        strncpy_s(event.additionalInfo, sizeof(event.additionalInfo), ("Path: " + sPath).c_str(), _TRUNCATE);

                        event.targetPid = pid;
                        event.timestamp = std::chrono::system_clock::now();

                        ReportThreat(event);
                    }

                    modules.push_back(info);
                }
                catch (...) {
                    // حماية كل ملف على حدة: تجاهل الموديول التالف واكمل
                }
            }

            {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_moduleCache[pid] = modules;
            }
        }
        catch (...) {}

        return modules;
    }

    ThreatLevel ModuleInspector::IsSuspiciousModule(const ModuleInfo& moduleInfo) const {
        try {
            for (const auto& pattern : m_suspiciousModules) {
                if (_wcsicmp(moduleInfo.name.c_str(), pattern.c_str()) == 0) {
                    return ThreatLevel::Medium;
                }
                if (moduleInfo.name.find(pattern) != std::wstring::npos) {
                    return ThreatLevel::Low;
                }
            }

            for (const auto& pattern : m_captureModules) {
                if (_wcsicmp(moduleInfo.name.c_str(), pattern.c_str()) == 0) {
                    return ThreatLevel::High;
                }
            }

            if (IsGraphicsDLL(moduleInfo.name)) {
                if (!ValidateMicrosoftSignature(moduleInfo)) {
                    return ThreatLevel::High;
                }
            }

            if (moduleInfo.signatureStatus == "Unsigned" && !IsSystemModule(moduleInfo.path)) {
                return ThreatLevel::Low;
            }
        }
        catch (...) {}

        return ThreatLevel::Low;
    }

    bool ModuleInspector::ValidateMicrosoftSignature(const ModuleInfo& moduleInfo) const {
        if (moduleInfo.isMicrosoftSigned) {
            return true;
        }
        if (IsSystemModule(moduleInfo.path)) {
            return true;
        }
        return false;
    }

    std::vector<std::wstring> ModuleInspector::GetSuspiciousModules() {
        return {
            L"hook.dll", L"inject.dll", L"intercept.dll", L"capturehook.dll",
            L"d3dhook.dll", L"d3d11hook.dll", L"dxgihook.dll", L"openglhook.dll",
            L"presenthook.dll", L"overlay.dll", L"gpuhook.dll", L"shothook.dll",
            L"minhook.dll", L"polyhook.dll", L"detours.dll", L"easyhook.dll",
            L"hook64.dll", L"libhook.dll"
        };
    }

    std::vector<std::wstring> ModuleInspector::GetCaptureModules() {
        return {
            L"libobs.dll", L"libobs-frontend-api.dll", L"vlc-core.dll", L"libvlc.dll",
            L"avcodec.dll", L"avformat.dll", L"avutil.dll", L"swscale.dll",
            L"ffmpeg.dll", L"gdiplus.dll", L"desktopduplication.dll",
            L"screen-capture-recorder.dll", L"virtual-audio-capturer.dll",
            L"dxtory.dll", L"action.dll", L"bandicam.dll", L"fraps.dll", L"camtasia.dll"
        };
    }

    std::vector<HMODULE> ModuleInspector::EnumerateModules(DWORD pid) {
        std::vector<HMODULE> modules;
        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);

        if (!hProcess) return modules;

        HMODULE hModules[1024];
        DWORD cbNeeded;

        if (EnumProcessModules(hProcess, hModules, sizeof(hModules), &cbNeeded)) {
            DWORD moduleCount = cbNeeded / sizeof(HMODULE);
            for (DWORD i = 0; i < moduleCount; i++) {
                modules.push_back(hModules[i]);
            }
        }

        CloseHandle(hProcess);
        return modules;
    }

    ModuleInfo ModuleInspector::GetModuleInfo(HMODULE hModule, DWORD pid) {
        ModuleInfo info;
        info.handle = hModule;

        HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
        if (!hProcess) return info;

        WCHAR modulePath[MAX_PATH * 2] = { 0 };
        MODULEINFO mi = { 0 };

        // 🚀 استخدام دالة العزل الجراحي للحماية من الانهيار
        if (SafeGetModuleInfo_SEH(hProcess, hModule, modulePath, MAX_PATH * 2, &mi)) {
            info.path = modulePath;
            info.name = modulePath;

            size_t pos = info.name.find_last_of(L"\\/");
            if (pos != std::wstring::npos) {
                info.name = info.name.substr(pos + 1);
            }
            info.size = mi.SizeOfImage;

            info.isMicrosoftSigned = IsSystemModule(info.path);
            info.signatureStatus = info.isMicrosoftSigned ? "Valid" : "Unsigned";
        }

        CloseHandle(hProcess);
        return info;
    }

    bool ModuleInspector::IsGraphicsDLL(const std::wstring& moduleName) const {
        try {
            static const std::vector<std::wstring> graphicsDLLs = {
                L"dxgi.dll", L"d3d11.dll", L"d3d12.dll", L"d3d10.dll",
                L"d3d9.dll", L"opengl32.dll", L"nvogl64.dll", L"aticfx64.dll", L"igdumd64.dll"
            };

            std::wstring lowerName = moduleName;
            std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), ::towlower);

            for (const auto& dll : graphicsDLLs) {
                std::wstring lowerDLL = dll;
                std::transform(lowerDLL.begin(), lowerDLL.end(), lowerDLL.begin(), ::towlower);
                if (lowerName == lowerDLL) return true;
            }
        }
        catch (...) {}
        return false;
    }

    bool ModuleInspector::IsSystemModule(const std::wstring& modulePath) const {
        if (modulePath.empty()) return false;

        try {
            WCHAR systemDir[MAX_PATH] = { 0 };
            GetSystemDirectoryW(systemDir, MAX_PATH);

            std::wstring lowerPath = modulePath;
            std::wstring lowerSystemDir = systemDir;

            std::transform(lowerPath.begin(), lowerPath.end(), lowerPath.begin(), ::towlower);
            std::transform(lowerSystemDir.begin(), lowerSystemDir.end(), lowerSystemDir.begin(), ::towlower);

            if (lowerPath.find(lowerSystemDir) == 0) return true;

            WCHAR windowsDir[MAX_PATH] = { 0 };
            GetWindowsDirectoryW(windowsDir, MAX_PATH);

            std::wstring lowerWindowsDir = windowsDir;
            std::transform(lowerWindowsDir.begin(), lowerWindowsDir.end(), lowerWindowsDir.begin(), ::towlower);

            if (lowerPath.find(lowerWindowsDir) == 0) return true;
        }
        catch (...) {}

        return false;
    }

} // namespace SecureCore