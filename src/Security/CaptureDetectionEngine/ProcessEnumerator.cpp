
#include "ProcessEnumerator.h"
#include "../../Common/SecureCoreConfig.h"
#include <windows.h> 
#include <objbase.h> // لبيئة COM
#include <psapi.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <shlwapi.h>
#include <algorithm>
#include <iomanip>
#include <sstream>
#include <cstring> 
#include <tlhelp32.h>
#include <vector>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "version.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "psapi.lib")

namespace SecureCore {

    // =========================================================================
    // 🛡️ غرف العزل الآمنة والمحسنة 
    // =========================================================================

    // دالة سحرية لإنهاء الخيوط بأمان تام ومنع الـ abort() عند إغلاق البرنامج
    static void SafeJoinThread(std::thread& t) {
        if (t.joinable()) {
            try {
                t.join();
            }
            catch (...) {
                // إذا فشل الدمج (بسبب Environment.Exit)، نفصل الخيط لمنع الانتحار
                try { t.detach(); }
                catch (...) {}
            }
        }
    }

    static wchar_t SafeToLower(wchar_t c) {
        if (c >= L'A' && c <= L'Z') return c + (L'a' - L'A');
        return c;
    }

    static bool SafeQueryFullProcessImageName_SEH(HANDLE hProcess, WCHAR* buffer, DWORD* size) {
        if (!hProcess || !buffer || !size) return false;
        __try { return QueryFullProcessImageNameW(hProcess, 0, buffer, size) != 0; }
        __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
    }

    static DWORD SafeGetFileVersionInfoSize_SEH(LPCWSTR filePath, LPDWORD dummy) {
        if (!filePath) return 0;
        __try { return GetFileVersionInfoSizeW(filePath, dummy); }
        __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
    }

    static bool SafeGetFileVersionInfo_SEH(LPCWSTR filePath, DWORD size, LPVOID data) {
        if (!filePath || !data) return false;
        __try { return GetFileVersionInfoW(filePath, 0, size, data) != 0; }
        __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
    }

    static LONG SafeWinVerifyTrust_SEH(WINTRUST_DATA* trustData) {
        if (!trustData) return TRUST_E_NOSIGNATURE;
        __try {
            GUID policyGUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            return WinVerifyTrust(nullptr, &policyGUID, trustData);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) { return TRUST_E_NOSIGNATURE; }
    }

    // =========================================================================

    ProcessEnumerator::ProcessEnumerator()
        : ProtectionModuleBase("ProcessEnumerator")
        , m_running(false)
        , m_scanIntervalMs(5000) {
        m_recordingPatterns = GetKnownRecordingProcesses();
        m_suspiciousPatterns = GetSuspiciousProcesses();
    }

    ProcessEnumerator::~ProcessEnumerator() {
        Shutdown();
    }

    ResultCode ProcessEnumerator::Initialize() {
        m_recordingPatterns = GetKnownRecordingProcesses();
        m_suspiciousPatterns = GetSuspiciousProcesses();
        return ResultCode::Success;
    }
    ResultCode ProcessEnumerator::Start() {
        if (m_running.load()) return ResultCode::AlreadyInitialized;

        // 🛡️ التخلص من الخيط القديم بـ detach بدلاً من join لمنع الانهيار
        if (m_monitorThread.joinable()) {
            try { m_monitorThread.detach(); }
            catch (...) {}
        }

        m_running.store(true);
        m_active.store(true);

        try {
            m_monitorThread = std::thread([this]() {
                HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
                try {
                    this->MonitoringThread();
                }
                catch (...) {
                    this->m_running.store(false);
                }
                if (SUCCEEDED(hr)) CoUninitialize();
                });
        }
        catch (...) {
            m_running.store(false);
            m_active.store(false);
            return ResultCode::SystemError;
        }

        return ResultCode::Success;
    }

    ResultCode ProcessEnumerator::Stop() {
        m_running.store(false);
        m_active.store(false);

        // 🛡️ الانفصال الصامت: لا ننتظر الخيط، نتركه يموت بسلام عند إغلاق البرنامج
        if (m_monitorThread.joinable()) {
            try { m_monitorThread.detach(); }
            catch (...) {}
        }

        return ResultCode::Success;
    }
    void ProcessEnumerator::MonitoringThread() {
        while (m_running.load()) {
            try {
                ScanProcesses();
            }
            catch (...) {}

            int slept = 0;
            while (slept < m_scanIntervalMs && m_running.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                slept += 100;
            }
        }
    }

    ResultCode ProcessEnumerator::Shutdown() {
        Stop();
        std::lock_guard<std::mutex> lock(m_mutex);
        m_scannedProcesses.clear();
        return ResultCode::Success;
    }

    std::wstring ProcessEnumerator::GetOriginalFilename(const std::wstring& filePath) {
        if (filePath.empty()) return L"";

        try {
            DWORD dummy;
            DWORD size = SafeGetFileVersionInfoSize_SEH(filePath.c_str(), &dummy);
            if (size == 0) return L"";

            std::vector<BYTE> buffer(size);
            if (!SafeGetFileVersionInfo_SEH(filePath.c_str(), size, buffer.data())) return L"";

            struct LANGANDCODEPAGE {
                WORD wLanguage;
                WORD wCodePage;
            } *lpTranslate;

            UINT cbTranslate;
            if (!VerQueryValueW(buffer.data(), L"\\VarFileInfo\\Translation", (LPVOID*)&lpTranslate, &cbTranslate)) return L"";
            if (cbTranslate < sizeof(LANGANDCODEPAGE)) return L"";

            wchar_t subBlock[256];
            swprintf_s(subBlock, 256, L"\\StringFileInfo\\%04x%04x\\OriginalFilename", lpTranslate[0].wLanguage, lpTranslate[0].wCodePage);

            LPVOID lpBuffer = nullptr;
            UINT dwBytes = 0;
            if (VerQueryValueW(buffer.data(), subBlock, &lpBuffer, &dwBytes)) {
                if (lpBuffer && dwBytes > 0) {
                    size_t len = dwBytes;
                    if (((wchar_t*)lpBuffer)[len - 1] == L'\0') len--;
                    return std::wstring((wchar_t*)lpBuffer, len);
                }
            }
        }
        catch (...) {}
        return L"";
    }

    bool ProcessEnumerator::CheckMaliciousMutexes() {
        try {
            std::vector<std::wstring> badMutexes = {
                L"CheatEngine", L"CheatEngine64", L"DBKProcListMutex",
                L"x64dbg", L"x32dbg", L"OllyDbg", L"ScyllaHideMutex",
                L"TitanHide", L"ProcessHacker", L"Global\\ProcessHacker",
                L"dnSpy", L"Fiddler.Mutex.Instance", L"Wireshark-Instance",
                L"OBSStudio", L"OBS", L"Bandicam", L"Global\\Bandicam",
                L"bdcam", L"Fraps", L"CamtasiaStudio", L"TechSmith.Camtasia",
                L"ShareX", L"MirillisAction", L"XSplit", L"Streamlabs OBS",
                L"Snagit", L"Global\\HookInjectMutex", L"Global\\MinHook", L"Global\\Detours"
            };

            for (const auto& mutexName : badMutexes) {
                HANDLE hMutex = OpenMutexW(SYNCHRONIZE, FALSE, mutexName.c_str());
                if (hMutex != NULL) {
                    CloseHandle(hMutex);
                    return true;
                }

                std::wstring globalMutex = L"Global\\" + mutexName;
                hMutex = OpenMutexW(SYNCHRONIZE, FALSE, globalMutex.c_str());
                if (hMutex != NULL) {
                    CloseHandle(hMutex);
                    return true;
                }
            }
        }
        catch (...) {}
        return false;
    }

    std::vector<ProcessInfo> ProcessEnumerator::ScanProcesses() {
        m_scansPerformed++;
        std::vector<ProcessInfo> processes;

        try {
            auto pids = GetProcessList();

            if (CheckMaliciousMutexes()) {
                ThreatEvent event;
                // 🛡️ تصفير الذاكرة بطريقة آمنة باستخدام memset بدلاً من = {0}
                memset(&event, 0, sizeof(ThreatEvent));

                event.level = ThreatLevel::High;
                event.category = ThreatCategory::ScreenRecording;
                strncpy_s(event.description, sizeof(event.description), "Malicious software detected via System Mutex", _TRUNCATE);
                strncpy_s(event.targetProcess, sizeof(event.targetProcess), "HiddenProcess", _TRUNCATE);
                event.targetPid = 0;
                event.timestamp = std::chrono::system_clock::now();

                ReportThreat(event);
            }

            for (DWORD pid : pids) {
                try {
                    ProcessInfo info = GetProcessInfo(pid);
                    if (info.name.empty()) continue;

                    std::wstring lowerProcessName = info.name;
                    std::transform(lowerProcessName.begin(), lowerProcessName.end(), lowerProcessName.begin(), SafeToLower);

                    bool isThreat = false;
                    std::wstring detectedName = info.name;
                    ThreatLevel threatLevel = ThreatLevel::Low;

                    if (MatchesKnownPattern(lowerProcessName)) {
                        isThreat = true;
                        threatLevel = ThreatLevel::High;
                    }
                    else {
                        if (!info.path.empty()) {
                            std::wstring originalName = GetOriginalFilename(info.path);
                            if (!originalName.empty()) {
                                std::wstring lowerOriginal = originalName;
                                std::transform(lowerOriginal.begin(), lowerOriginal.end(), lowerOriginal.begin(), SafeToLower);

                                if (MatchesKnownPattern(lowerOriginal)) {
                                    isThreat = true;
                                    threatLevel = ThreatLevel::High;
                                    detectedName = originalName + L" (Renamed from " + info.name + L")";
                                }
                            }
                        }
                    }

                    if (!isThreat) {
                        threatLevel = IsRecordingSoftware(info);
                        if (threatLevel != ThreatLevel::Low) {
                            isThreat = true;
                        }
                    }

                    if (isThreat) {
                        ThreatEvent event;
                        memset(&event, 0, sizeof(ThreatEvent)); // 🛡️ تصفير آمن

                        std::string sProcessName(detectedName.begin(), detectedName.end());
                        std::string descStr = "Detected potential recording/malicious software: " + sProcessName;

                        event.level = threatLevel;
                        event.category = ThreatCategory::ScreenRecording;
                        strncpy_s(event.description, sizeof(event.description), descStr.c_str(), _TRUNCATE);
                        strncpy_s(event.targetProcess, sizeof(event.targetProcess), sProcessName.c_str(), _TRUNCATE);
                        event.targetPid = pid;
                        event.timestamp = std::chrono::system_clock::now();

                        ReportThreat(event);
                    }

                    processes.push_back(info);
                }
                catch (...) {}
            }
        }
        catch (...) {}

        return processes;
    }

    ThreatLevel ProcessEnumerator::IsRecordingSoftware(const ProcessInfo& processInfo) const {
        try {
            for (const auto& pattern : m_recordingPatterns) {
                if (_wcsicmp(processInfo.name.c_str(), pattern.c_str()) == 0) return ThreatLevel::High;
                if (processInfo.name.find(pattern) != std::wstring::npos) return ThreatLevel::Medium;
            }

            for (const auto& pattern : m_suspiciousPatterns) {
                if (processInfo.name.find(pattern) != std::wstring::npos) return ThreatLevel::Medium;
            }

            if (processInfo.signatureStatus == "Unsigned" && processInfo.sha256Hash.empty()) {
                return ThreatLevel::Low;
            }
        }
        catch (...) {}
        return ThreatLevel::Low;
    }

    std::vector<std::wstring> ProcessEnumerator::GetKnownRecordingProcesses() {
        return {
            L"obsstudio.exe", L"wegame.exe", L"screenrecorder.exe", L"recorder.exe",
            L"obs.exe", L"obs64.exe", L"streamlabs obs.exe", L"streamlabs desktop.exe",
            L"xsplit.exe", L"xsplit.core.exe", L"action.exe", L"mirillis.action.exe",
            L"bandicam.exe", L"bdcam.exe", L"fraps.exe", L"fraps64.exe",
            L"camtasia.exe", L"camtasiastudio.exe", L"camtasiarecorder.exe",
            L"sharex.exe", L"sharex.screencapture.exe", L"greenshot.exe",
            L"snagit.exe", L"snagit32.exe", L"snagiteditor.exe",
            L"loom.exe", L"flashbackpro.exe", L"flashbackrecorder.exe",
            L"gom cam.exe", L"dxtory.exe", L"ezvid.exe", L"debut.exe",
            L"loilogamerecorder.exe", L"playclaw.exe", L"taksi.exe",
            L"vmix64.exe", L"wirecast.exe", L"captura.exe", L"screenrec.exe",
            L"movavi screen recorder.exe", L"icecreamscreenrecorder.exe",
            L"cheatengine", L"x64dbg", L"x32dbg", L"ollydbg", L"windbg",
            L"immunity", L"ghidra", L"radare2", L"ida", L"ida64",
            L"processhacker", L"wireshark", L"fiddler", L"charles",
            L"dumpcap", L"tcpview", L"procmon", L"regmon", L"filemon",
            L"gmer", L"dnspy", L"ilspy", L"de4dot", L"scylla",
            L"resourcehacker", L"peid", L"pestudio", L"exeinfope",
            L"joebox", L"cuckoo"
        };
    }

    std::vector<std::wstring> ProcessEnumerator::GetSuspiciousProcesses() {
        return {
            L"hook", L"inject", L"intercept", L"capture", L"sniff",
            L"spy", L"monitor", L"keylog", L"hack", L"cheat",
            L"screenrecorder", L"screencapture", L"keylogger",
            L"packet_sniffer", L"injector", L"dll_injector",
            L"dumper", L"memory_dumper", L"stealer", L"rootkit",
            L"bypass", L"speedhack", L"gamehack", L"trainer"
        };
    }

    std::vector<DWORD> ProcessEnumerator::GetProcessList() {
        std::vector<DWORD> pids;
        try {
            HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnapshot == INVALID_HANDLE_VALUE) return pids;

            PROCESSENTRY32 pe32;
            pe32.dwSize = sizeof(PROCESSENTRY32);

            if (Process32First(hSnapshot, &pe32)) {
                do { pids.push_back(pe32.th32ProcessID); } while (Process32Next(hSnapshot, &pe32));
            }
            CloseHandle(hSnapshot);
        }
        catch (...) {}
        return pids;
    }

    ProcessInfo ProcessEnumerator::GetProcessInfo(DWORD pid) {
        ProcessInfo info;
        info.pid = pid;
        info.detectionTime = std::chrono::system_clock::now();

        try {
            HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (!hProcess) return info;

            WCHAR processPath[MAX_PATH] = { 0 };
            DWORD size = MAX_PATH;

            if (SafeQueryFullProcessImageName_SEH(hProcess, processPath, &size)) {
                info.path = processPath;
                info.name = processPath;

                size_t pos = info.name.find_last_of(L"\\/");
                if (pos != std::wstring::npos) {
                    info.name = info.name.substr(pos + 1);
                }
            }

            info.signatureStatus = GetSignatureStatus(info.path);
            info.companyName = GetCompanyName(info.path);

            if (info.signatureStatus == "Unsigned" || info.signatureStatus == "Invalid") {
                info.sha256Hash = ComputeSHA256(info.path);
            }

            CloseHandle(hProcess);
        }
        catch (...) {}

        return info;
    }

    std::string ProcessEnumerator::ComputeSHA256(const std::wstring& filePath) {
        if (filePath.empty()) return "";

        try {
            HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hFile == INVALID_HANDLE_VALUE) return "";

            HCRYPTPROV hProv = 0;
            HCRYPTHASH hHash = 0;
            BYTE buffer[8192];
            DWORD bytesRead = 0;
            BYTE hash[32];
            DWORD hashLen = 32;
            std::string result = "";

            if (!CryptAcquireContext(&hProv, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
                CloseHandle(hFile); return "";
            }

            if (!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
                CryptReleaseContext(hProv, 0); CloseHandle(hFile); return "";
            }

            while (ReadFile(hFile, buffer, sizeof(buffer), &bytesRead, nullptr) && bytesRead > 0) {
                if (!CryptHashData(hHash, buffer, bytesRead, 0)) break;
            }

            if (CryptGetHashParam(hHash, HP_HASHVAL, hash, &hashLen, 0)) {
                std::ostringstream oss;
                oss << std::hex << std::setfill('0');
                for (DWORD i = 0; i < hashLen; i++) oss << std::setw(2) << (int)hash[i];
                result = oss.str();
            }

            CryptDestroyHash(hHash);
            CryptReleaseContext(hProv, 0);
            CloseHandle(hFile);
            return result;
        }
        catch (...) {}
        return "";
    }

    std::string ProcessEnumerator::GetSignatureStatus(const std::wstring& filePath) {
        if (filePath.empty()) return "Unknown";

        try {
            WINTRUST_FILE_INFO fileInfo = {};
            fileInfo.cbStruct = sizeof(WINTRUST_FILE_INFO);
            fileInfo.pcwszFilePath = filePath.c_str();

            WINTRUST_DATA trustData = {};
            trustData.cbStruct = sizeof(WINTRUST_DATA);
            trustData.dwUIChoice = WTD_UI_NONE;
            trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
            trustData.dwUnionChoice = WTD_CHOICE_FILE;
            trustData.pFile = &fileInfo;
            trustData.dwStateAction = WTD_STATEACTION_VERIFY;

            LONG result = SafeWinVerifyTrust_SEH(&trustData);

            trustData.dwStateAction = WTD_STATEACTION_CLOSE;
            SafeWinVerifyTrust_SEH(&trustData);

            if (result == 0) return "Valid";
            else if (result == TRUST_E_NOSIGNATURE) return "Unsigned";
            else if (result == TRUST_E_EXPLICIT_DISTRUST) return "Revoked";
            else return "Invalid";
        }
        catch (...) {}
        return "Unknown";
    }

    std::string ProcessEnumerator::GetCompanyName(const std::wstring& filePath) {
        if (filePath.empty()) return "";

        try {
            DWORD dummy = 0;
            DWORD size = SafeGetFileVersionInfoSize_SEH(filePath.c_str(), &dummy);
            if (size == 0) return "";

            std::vector<BYTE> buffer(size);
            if (!SafeGetFileVersionInfo_SEH(filePath.c_str(), size, buffer.data())) return "";

            LPVOID companyInfo = nullptr;
            UINT companyLen = 0;
            std::wstring subBlock = L"\\StringFileInfo\\040904b0\\CompanyName";

            if (VerQueryValueW(buffer.data(), subBlock.c_str(), &companyInfo, &companyLen)) {
                if (companyInfo && companyLen > 0) {
                    size_t len = companyLen;
                    if (((wchar_t*)companyInfo)[len - 1] == L'\0') len--;
                    std::wstring company((wchar_t*)companyInfo, len);
                    return std::string(company.begin(), company.end());
                }
            }
        }
        catch (...) {}
        return "";
    }

    bool ProcessEnumerator::MatchesKnownPattern(const std::wstring& processName) const {
        try {
            std::wstring lowerName = processName;
            std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), SafeToLower);

            for (const auto& pattern : m_recordingPatterns) {
                std::wstring lowerPattern = pattern;
                std::transform(lowerPattern.begin(), lowerPattern.end(), lowerPattern.begin(), SafeToLower);
                if (lowerName.find(lowerPattern) != std::wstring::npos) return true;
            }
        }
        catch (...) {}
        return false;
    }

} // namespace SecureCore