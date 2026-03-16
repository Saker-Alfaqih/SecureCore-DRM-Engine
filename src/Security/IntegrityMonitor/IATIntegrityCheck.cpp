#include "IATIntegrityCheck.h"
#include "../../Common/SecureCoreConfig.h"
#include <windows.h> // 🛡️ ضروري جداً لضمان عمل SEH (__try/__except)
#include <psapi.h>
#include <imagehlp.h>
#include <algorithm>
#include <cstring> // من أجل strncpy_s
#include <chrono>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "imagehlp.lib")

namespace SecureCore {

    IATIntegrityCheck::IATIntegrityCheck()
        : ProtectionModuleBase("IATIntegrityCheck") {
    }

    IATIntegrityCheck::~IATIntegrityCheck() {
        Shutdown();
    }

    ResultCode IATIntegrityCheck::Initialize() {
        auto criticalAPIs = GetCriticalAPIs();
        return ResultCode::Success;
    }

    ResultCode IATIntegrityCheck::Start() {
        m_active.store(true);
        return ResultCode::Success;
    }

    ResultCode IATIntegrityCheck::Stop() {
        m_active.store(false);
        return ResultCode::Success;
    }

    ResultCode IATIntegrityCheck::Shutdown() {
        Stop();

        std::lock_guard<std::mutex> lock(m_mutex);
        m_originalAddresses.clear();
        m_cleanIATState.clear();

        return ResultCode::Success;
    }

    std::vector<IATEntry> IATIntegrityCheck::CheckIATIntegrity() {
        m_scansPerformed++;

        std::vector<IATEntry> hookedEntries;

        try {
            HMODULE hModules[1024];
            DWORD cbNeeded;

            if (EnumProcessModules(GetCurrentProcess(), hModules, sizeof(hModules), &cbNeeded)) {
                DWORD moduleCount = cbNeeded / sizeof(HMODULE);

                for (DWORD i = 0; i < moduleCount; i++) {
                    // 🛑 الإصلاح الأهم: استخدام catch(...) بدلاً من catch(std::exception)
                    // لضمان ابتلاع أخطاء SEH الناتجة عن ملفات .NET الوهمية
                    try {
                        auto entries = CheckModuleIAT(hModules[i]);

                        // Filter for hooked entries
                        for (const auto& entry : entries) {
                            if (entry.isHooked) {
                                hookedEntries.push_back(entry);

                                ThreatEvent event;
                                event.level = ThreatLevel::Low;
                                event.category = ThreatCategory::APIHooking;

                                std::string descStr = "API hooking detected: " + entry.functionName;
                                std::string infoStr = "Hook type: " + entry.hookType;

                                // 🛡️ استخدام الحجم الآمن _TRUNCATE لمنع انهيار البرنامج بسبب طفح النصوص
                                strncpy_s(event.description, sizeof(event.description), descStr.c_str(), _TRUNCATE);
                                strncpy_s(event.additionalInfo, sizeof(event.additionalInfo), infoStr.c_str(), _TRUNCATE);
                                strncpy_s(event.targetProcess, sizeof(event.targetProcess), "CurrentProcess", _TRUNCATE);

                                event.timestamp = std::chrono::system_clock::now();

                                ReportThreat(event);
                            }
                        }
                    }
                    catch (...) {
                        // 🚀 تخطي الموديول المشفر/المحمي وإكمال فحص باقي الموديولات بسلاسة
                        continue;
                    }
                }
            }
        }
        catch (...) {} // حماية الدالة بالكامل

        return hookedEntries;
    }

    // =========================================================================
    // 🛡️ غرف العزل الآمنة (SEH Quarantine Zones) 
    // =========================================================================

    // قراءة هيكل بيانات بأمان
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

    // قراءة نص (String) من الذاكرة بأمان حرفاً بحرف
    static bool SafeReadString(void* src, char* buffer, size_t maxSize) {
        if (!src || !buffer || maxSize == 0) return false;
        __try {
            char* pChar = static_cast<char*>(src);
            size_t i = 0;
            for (; i < maxSize - 1; i++) {
                buffer[i] = pChar[i];
                if (pChar[i] == '\0') break;
            }
            buffer[i] = '\0'; // ضمان إغلاق النص
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            buffer[0] = '\0';
            return false;
        }
    }

    // دالة مساعدة لقراءة البايتات بأمان
    static bool SafeReadBytes(uintptr_t address, BYTE* buffer, size_t size) {
        if (address == 0 || !buffer) return false;
        __try {
            BYTE* ptr = reinterpret_cast<BYTE*>(address);
            for (size_t i = 0; i < size; i++) {
                buffer[i] = ptr[i];
            }
            return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
    }

    // =========================================================================

    std::vector<IATEntry> IATIntegrityCheck::CheckModuleIAT(HMODULE moduleHandle) {
        std::vector<IATEntry> iatEntries;

        if (!moduleHandle) {
            return iatEntries;
        }

        BYTE* pBase = reinterpret_cast<BYTE*>(moduleHandle);

        // 1. قراءة DOS Header بأمان
        IMAGE_DOS_HEADER dosHeader;
        if (!SafeRead(pBase, &dosHeader, sizeof(dosHeader))) return iatEntries;
        if (dosHeader.e_magic != IMAGE_DOS_SIGNATURE) return iatEntries;

        // 2. قراءة NT Headers بأمان
        IMAGE_NT_HEADERS ntHeaders;
        if (!SafeRead(pBase + dosHeader.e_lfanew, &ntHeaders, sizeof(ntHeaders))) return iatEntries;
        if (ntHeaders.Signature != IMAGE_NT_SIGNATURE) return iatEntries;

        // 3. الوصول لعنوان جدول الاستيراد
        DWORD importDirRVA = ntHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        if (importDirRVA == 0) return iatEntries;

        DWORD currentDescRVA = importDirRVA;

        while (true) {
            IMAGE_IMPORT_DESCRIPTOR importDesc;
            if (!SafeRead(pBase + currentDescRVA, &importDesc, sizeof(importDesc))) break;

            if (importDesc.Name == 0 && importDesc.FirstThunk == 0) break;

            char dllName[256] = { 0 };
            if (!SafeReadString(pBase + importDesc.Name, dllName, sizeof(dllName))) {
                currentDescRVA += sizeof(IMAGE_IMPORT_DESCRIPTOR);
                continue;
            }

            DWORD thunkRVA = importDesc.FirstThunk;
            DWORD originalThunkRVA = (importDesc.OriginalFirstThunk != 0) ?
                importDesc.OriginalFirstThunk : importDesc.FirstThunk;

            while (true) {
                IMAGE_THUNK_DATA pThunk;
                IMAGE_THUNK_DATA pOriginalThunk;

                if (!SafeRead(pBase + thunkRVA, &pThunk, sizeof(IMAGE_THUNK_DATA))) break;
                if (!SafeRead(pBase + originalThunkRVA, &pOriginalThunk, sizeof(IMAGE_THUNK_DATA))) break;

                if (pThunk.u1.Function == 0) break;

                IATEntry entry;

                if (pOriginalThunk.u1.Ordinal & IMAGE_ORDINAL_FLAG) {
                    char funcName[64];
                    snprintf(funcName, sizeof(funcName), "Ordinal_%llu", pOriginalThunk.u1.Ordinal & 0xFFFF);
                    entry.functionName = funcName;
                }
                else {
                    DWORD nameRVA = (DWORD)pOriginalThunk.u1.AddressOfData;
                    char funcNameBuffer[256] = { 0 };

                    if (SafeReadString(pBase + nameRVA + 2, funcNameBuffer, sizeof(funcNameBuffer))) {
                        entry.functionName = funcNameBuffer;
                    }
                    else {
                        entry.functionName = "Unknown_Unreadable";
                    }
                }

                auto criticalAPIs = GetCriticalAPIs();
                bool isCritical = std::find(criticalAPIs.begin(), criticalAPIs.end(),
                    entry.functionName) != criticalAPIs.end();

                if (isCritical) {
                    entry.currentAddress = pThunk.u1.Function;
                    entry.originalAddress = GetOriginalAddress(dllName, entry.functionName);

                    entry.isHooked = (entry.currentAddress != entry.originalAddress) ||
                        IsHookTrampoline(entry.currentAddress);

                    if (entry.isHooked) {
                        entry.hookType = GetHookType(entry.currentAddress);
                    }
                    else {
                        entry.hookType = "Not hooked";
                    }

                    iatEntries.push_back(entry);
                }

                thunkRVA += sizeof(IMAGE_THUNK_DATA);
                originalThunkRVA += sizeof(IMAGE_THUNK_DATA);
            }

            currentDescRVA += sizeof(IMAGE_IMPORT_DESCRIPTOR);
        }

        return iatEntries;
    }

    std::vector<std::string> IATIntegrityCheck::GetCriticalAPIs() {
        return {
            "BitBlt", "StretchBlt", "CreateCompatibleDC", "SelectObject",
            "GetDIBits", "SetDIBits", "GetProcAddress", "LoadLibraryA",
            "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
            "NtQueryInformationProcess", "NtReadVirtualMemory",
            "NtWriteVirtualMemory", "NtProtectVirtualMemory",
            "VirtualProtect", "VirtualAlloc", "VirtualFree",
            "CreateRemoteThread", "WriteProcessMemory",
            "ReadProcessMemory", "OpenProcess", "Present",
            "Present1", "EndFrame", "Present DXGI",
            "IDXGIOutputDuplication", "AcquireNextFrame",
            "GetFramePointerShape", "GetMousePointer"
        };
    }

    std::vector<IATEntry> IATIntegrityCheck::GetIATEntries(HMODULE moduleHandle) {
        return CheckModuleIAT(moduleHandle);
    }

    uintptr_t IATIntegrityCheck::GetOriginalAddress(const std::string& moduleName,
        const std::string& functionName) {
        std::string key = moduleName + "::" + functionName;

        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto it = m_originalAddresses.find(key);
            if (it != m_originalAddresses.end()) {
                return it->second;
            }
        }

        // 🛡️ حماية تحميل المكتبات (لأن بعض ملفات C# قد تتسبب في خطأ عند محاولة تحميلها كـ C++ DLL)
        HMODULE hModule = nullptr;
        try {
            hModule = LoadLibraryA(moduleName.c_str());
        }
        catch (...) {}

        if (!hModule) {
            return 0;
        }

        uintptr_t address = 0;
        try {
            address = reinterpret_cast<uintptr_t>(GetProcAddress(hModule, functionName.c_str()));
        }
        catch (...) {}

        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_originalAddresses[key] = address;
        }

        return address;
    }

    bool IATIntegrityCheck::IsHookTrampoline(uintptr_t address) const {
        if (address == 0) return false;

        __try {
            BYTE* pCode = reinterpret_cast<BYTE*>(address);

            if (pCode[0] == 0xE9 || pCode[0] == 0xEB) return true;
            if (pCode[0] == 0x68 && pCode[5] == 0xC3) return true;
            if (pCode[0] == 0xB8 && pCode[5] == 0xFF && pCode[6] == 0xE0) return true;
            if (pCode[0] == 0x90 && pCode[1] == 0x90 && pCode[2] == 0x90 &&
                pCode[3] == 0x90 && pCode[4] == 0x90) return true;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
        return false;
    }

    std::string IATIntegrityCheck::GetHookType(uintptr_t address) const {
        if (address == 0) return "Unknown";

        BYTE code[8] = { 0 };

        if (SafeReadBytes(address, code, 8)) {
            if (code[0] == 0xE9) return "JMP relative";
            if (code[0] == 0xEB) return "JMP short";
            if (code[0] == 0x68 && code[5] == 0xC3) return "PUSH/RET";
            if (code[0] == 0xB8 && code[5] == 0xFF && code[6] == 0xE0) return "MOV/JMP";
            if (code[0] == 0x90 && code[1] == 0x90) return "Hotpatch";
            return "Unknown";
        }
        else {
            return "Unknown (access violation)";
        }
    }

} // namespace SecureCore