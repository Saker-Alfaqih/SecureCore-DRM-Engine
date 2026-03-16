#pragma once
// 🛡️ الحل الجذري لمشكلة تعارض مكتبات الشبكة في ويندوز
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "../../Common/IProtectionModule.h" // مسار الكلاس الأساسي

// 🛡️ يجب تضمين مكتبات الشبكة الحديثة *قبل* windows.h دائماً


#include <string>
#include <vector>
#include <atomic>
#include <thread>

namespace SecureCore {

    class VmEnvironmentDetector : public ProtectionModuleBase {
    public:
        VmEnvironmentDetector();
        ~VmEnvironmentDetector() override;

        // دوال دورة حياة الوحدة (Module Lifecycle)
        ResultCode Initialize() override;
        ResultCode Start() override;
        ResultCode Stop() override;
        ResultCode Shutdown() override;

        // الفحص الفوري
        void ForceCheck();

        // الحصول على التقرير المفصل
        std::string GetDetailedReport() const;

    private:
        // خيط المراقبة الخلفي
        //void MonitoringThread();

        // تنفيذ الفحص وإرجاع النتيجة
        int RunScan();
        std::atomic<bool> m_running;
        std::thread m_monitorThread;
        int m_totalScore;
        std::string m_reportLog;
        //int m_checkIntervalMs; // فترة الانتظار بين الفحوصات

        // الأوزان والحدود
        static constexpr int WEIGHT_TPM = 30;
        static constexpr int WEIGHT_TIMING = 20;
        static constexpr int WEIGHT_CPUID = 25;
        static constexpr int WEIGHT_MAC = 10;
        static constexpr int WEIGHT_SMBIOS = 20;
        static constexpr int WEIGHT_DRIVERS = 20;
        static constexpr int WEIGHT_PNP = 15;
        static constexpr int WEIGHT_NETWORK = 10;
        static constexpr int WEIGHT_GPU = 15;
        static constexpr int WEIGHT_ACPI = 30;
        static constexpr int WEIGHT_MEMORY = 15;
        static constexpr int WEIGHT_RDTSC_JITTER = 25;

        static constexpr int SCORE_THRESHOLD_STRONG = 60;
        static constexpr unsigned long LONG_LATENCY_THRESHOLD = 4000; // ms
        static constexpr int TIMING_SAMPLES = 512; // for jitter

        // دوال الكشف والمساعدة
        std::string CheckCpuidHypervisor();
        bool CheckMacAddressArtifacts();
        unsigned long CheckTimingAttackMedian();
        bool CheckSmbiosViaWmi(std::string& outInfo);
        int CheckTpmStatusWmi(std::string& tpmInfo);
        bool CheckVmServicesOrDrivers();
        bool CheckPnPDevices();
        unsigned long CheckNetworkLatencyToPublic(const std::string& host = "8.8.8.8", int port = 53);
        bool WmiQuery(const std::wstring& namespacePath, const std::wstring& query, const std::wstring& propertyName, std::string& resultResult);
        bool CheckFirmwareSmbiosUsingGetSystemFirmwareTable(std::string& outInfo);

        // الفحوصات المتقدمة
        bool CheckAcpiTablesForVmSignatures(std::string& outInfo);
        bool CheckGpuVendor(std::string& outInfo);
        bool CheckVmToolsFilesOrPaths();
        bool CheckPciVendors(std::string& outInfo);
        bool CheckHypervRootPartition();
        bool CheckMemoryLatencyBenchmark(unsigned long& ms);
        bool CheckRDTSCJitter(double& stddev, unsigned long& median);

        // فحوصات بيئة التحليل
        bool CheckSandboxArtifacts();

        // أدوات مساعدة
        void AddLog(const std::string& message);
    };

} // namespace SecureCore