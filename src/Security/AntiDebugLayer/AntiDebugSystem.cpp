#include "AntiDebugSystem.h"
#include "../../Common/SecureCoreConfig.h"
#include <cstring> // من أجل strncpy_s و memset
#include <thread>
#include <chrono>
#include <ntstatus.h>
#include <winternl.h> 

#ifndef STATUS_INVALID_DISPOSITION
#define STATUS_INVALID_DISPOSITION ((NTSTATUS)0xC0000026L)
#endif

// Define NtQueryInformationProcess if not available
typedef NTSTATUS(NTAPI* pfnNtQueryInformationProcess)(
    HANDLE ProcessHandle,
    DWORD ProcessInformationClass,
    PVOID ProcessInformation,
    DWORD ProcessInformationLength,
    PDWORD ReturnLength
    );

#ifndef ProcessDebugPort
#define ProcessDebugPort 7
#endif

#ifndef ProcessDebugObjectHandle
#define ProcessDebugObjectHandle 30
#endif


namespace SecureCore {

    // =========================================================================
    // 🛡️ دالة الإغلاق الآمن للخيوط لمنع الـ abort()
    // =========================================================================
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

    AntiDebugSystem::AntiDebugSystem()
        : ProtectionModuleBase("AntiDebugSystem")
        , m_running(false)
        , m_checkIntervalMs(5000)
        , m_detections(0) {
    }

    AntiDebugSystem::~AntiDebugSystem() {
        Shutdown();
    }

    ResultCode AntiDebugSystem::Initialize() {
        const auto& config = ConfigManager::GetInstance().GetConfig();
        if (!config.enableAntiDebug) {
            return ResultCode::Success;
        }

        // ⏱️ حساب وقت الأساس للبحث عن تلاعب في التوقيت (Stepping)
        auto start = std::chrono::high_resolution_clock::now();
        volatile int sum = 0;
        for (int i = 0; i < 10000; i++) { sum += i; }
        auto end = std::chrono::high_resolution_clock::now();
        m_baselineDurationNs = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();

        return ResultCode::Success;
    }

    ResultCode AntiDebugSystem::Start() {
        std::lock_guard<std::mutex> lock(m_callbackMutex);

        if (m_running.load()) {
            return ResultCode::AlreadyInitialized;
        }

        // 🛡️ تنظيف الخيط القديم لضمان عدم الاصطدام
        SafeJoinThread(m_monitorThread);

        // 🚀 الفحص الفوري قبل تشغيل الخيط
        try {
            IsDebuggerPresent();
        }
        catch (...) {}

        m_running.store(true);
        m_active.store(true);

        try {
            m_monitorThread = std::thread([this]() {
                // 🛡️ درع فولاذي يحمي الخيط من الموت
                try {
                    this->MonitoringThread();
                }
                catch (...) {
                    this->m_running.store(false);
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

    ResultCode AntiDebugSystem::Stop() {
        m_running.store(false);
        m_active.store(false);

        // 🛡️ إيقاف الخيط بسلام
        SafeJoinThread(m_monitorThread);

        return ResultCode::Success;
    }

    ResultCode AntiDebugSystem::Shutdown() {
        Stop();
        return ResultCode::Success;
    }

    bool AntiDebugSystem::IsDebuggerPresent() {
        m_scansPerformed++;

        bool debuggerDetected = false;
        std::string detectionMethod;

        try {
            if (CheckIsDebuggerPresent()) {
                debuggerDetected = true;
                detectionMethod = "IsDebuggerPresent API";
            }
            else if (CheckRemoteDebuggerPresent()) {
                debuggerDetected = true;
                detectionMethod = "CheckRemoteDebuggerPresent API";
            }
            else if (CheckNtQueryInformationProcess()) {
                debuggerDetected = true;
                detectionMethod = "NtQueryInformationProcess";
            }
           /* else if (CheckTimingAnomaly()) {
                debuggerDetected = true;
                detectionMethod = "Timing anomaly";
            }*/
            else if (CheckHardwareBreakpoints()) {
                debuggerDetected = true;
                detectionMethod = "Hardware breakpoint";
            }
            else if (CheckDebugObject()) {
                debuggerDetected = true;
                detectionMethod = "Debug object";
            }
            // ⛔ تم تعليق هذا الفحص لأنه يسبب إنذارات كاذبة ويؤخر البرنامج
            // else if (CheckOutputDebugString()) { ... }
            else if (CheckInt3Breakpoints()) {
                debuggerDetected = true;
                detectionMethod = "INT 3 breakpoint";
            }
           /* else if (CheckExceptionDebugging()) {
                debuggerDetected = true;
                detectionMethod = "Exception debugging";
            }*/

            if (debuggerDetected) {
                m_detections++;
                ThreatEvent event;
                // 🛡️ السحر: تصفير الذاكرة يدوياً لضمان قراءتها بأمان في C#
                memset(&event, 0, sizeof(ThreatEvent));

                event.level = ThreatLevel::Critical;
                // يجب أن تتأكد أن ThreatCategory::Debugging يطابق الرقم الذي تتوقعه في C# (غالباً 1)
                event.category = ThreatCategory::Debugging;

                std::string descStr = "Debugger detected: " + detectionMethod;
                strncpy_s(event.description, sizeof(event.description), descStr.c_str(), _TRUNCATE);
                strncpy_s(event.targetProcess, sizeof(event.targetProcess), "Self", _TRUNCATE);

                event.targetPid = GetCurrentProcessId();
                event.timestamp = std::chrono::system_clock::now();

                ReportThreat(event);
            }
        }
        catch (...) {
            // نبتلع الخطأ حتى لا نموت
            return false;
        }

        return debuggerDetected;
    }

    void AntiDebugSystem::ForceCheck() {
        try {
            IsDebuggerPresent();
        }
        catch (...) {}
    }

    void AntiDebugSystem::MonitoringThread() {
        while (m_running.load()) {

            // 🛡️ درع داخلي لحماية دورة الفحص المستمرة
            try {
                IsDebuggerPresent();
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

    bool AntiDebugSystem::CheckIsDebuggerPresent() {
        return ::IsDebuggerPresent() != FALSE;
    }

    bool AntiDebugSystem::CheckRemoteDebuggerPresent() {
        BOOL isDebuggerPresent = FALSE;
        if (::CheckRemoteDebuggerPresent(GetCurrentProcess(), &isDebuggerPresent)) {
            return isDebuggerPresent != FALSE;
        }
        return false;
    }

    bool AntiDebugSystem::CheckNtQueryInformationProcess() {
        HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
        if (!hNtdll) {
            return false;
        }

        pfnNtQueryInformationProcess NtQueryInformationProcess =
            reinterpret_cast<pfnNtQueryInformationProcess>(
                GetProcAddress(hNtdll, "NtQueryInformationProcess"));

        if (!NtQueryInformationProcess) {
            return false;
        }

        DWORD debugPort = 0;
        NTSTATUS status = NtQueryInformationProcess(
            GetCurrentProcess(),
            ProcessDebugPort,
            &debugPort,
            sizeof(debugPort),
            nullptr);

        if (NT_SUCCESS(status) && debugPort != 0) {
            return true;
        }

        HANDLE debugObject = nullptr;
        status = NtQueryInformationProcess(
            GetCurrentProcess(),
            ProcessDebugObjectHandle,
            &debugObject,
            sizeof(debugObject),
            nullptr);

        if (NT_SUCCESS(status) && debugObject != nullptr) {
            return true;
        }

        return false;
    }

    bool AntiDebugSystem::CheckTimingAnomaly() {
        auto start = std::chrono::high_resolution_clock::now();

        volatile int sum = 0;
        for (int i = 0; i < 10000; i++) {
            sum += i;
        }

        auto end = std::chrono::high_resolution_clock::now();
        auto currentDuration = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();

        // تجنب القسمة على صفر
        if (m_baselineDurationNs == 0) m_baselineDurationNs = 1;

        if (currentDuration > m_baselineDurationNs * 10) {
            return true;
        }

        return false;
    }

    bool AntiDebugSystem::CheckHardwareBreakpoints() {
        CONTEXT context = {};
        context.ContextFlags = CONTEXT_DEBUG_REGISTERS;

        if (GetThreadContext(GetCurrentThread(), &context)) {
            if (context.Dr0 != 0 || context.Dr1 != 0 ||
                context.Dr2 != 0 || context.Dr3 != 0) {
                return true;
            }
        }
        return false;
    }

    bool AntiDebugSystem::CheckDebugObject() {
        return CheckNtQueryInformationProcess();
    }

    // ⛔ تم تعطيل هذه الدالة عمداً في الاستدعاء الرئيسي لأنها تسبب تأخيراً وإنذارات كاذبة
    bool AntiDebugSystem::CheckOutputDebugString() {
        auto start = std::chrono::high_resolution_clock::now();
        OutputDebugStringA("SecureCore Anti-Debug Check");
        auto end = std::chrono::high_resolution_clock::now();
        auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();

        if (duration > 100) {
            return true;
        }
        return false;
    }

    bool AntiDebugSystem::CheckInt3Breakpoints() {
      /*  auto funcPtr = &AntiDebugSystem::IsDebuggerPresent;
        void* currentFunc = *reinterpret_cast<void**>(&funcPtr);

        __try {
            BYTE* pCode = reinterpret_cast<BYTE*>(currentFunc);
            for (int i = 0; i < 100; i++) {
                if (pCode[i] == 0xCC) {
                    return true;
                }
            }
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
        }*/
        return false;
    }

    bool AntiDebugSystem::CheckExceptionDebugging() {
        __try {
            RaiseException(0x406D1388, 0, 0, nullptr);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            return false;
        }
        return true;
    }

} // namespace SecureCore