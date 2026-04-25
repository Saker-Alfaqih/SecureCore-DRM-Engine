//#pragma once 
//
//namespace SecureCore {
//  
//        // دالة التحقق من سلامة تدفق الزمن 
//        bool IsTimeFlowBroken();
//    
//}

#pragma once
#include "../Common/IProtectionModule.h" // تأكد من مسار الكلاس الأساسي
#include "../Common/SecureCoreTypes.h"
#include <thread>
#include <atomic>
#include <windows.h>
#include <winternl.h>

namespace SecureCore {

    class TimeIntegrityGuard : public ProtectionModuleBase {
    public:
        TimeIntegrityGuard();
        ~TimeIntegrityGuard();

        // دوال التحكم القياسية للمحرك
        ResultCode Initialize() override;
        ResultCode Start() override;
        ResultCode Stop() override;
        ResultCode Shutdown() override;
        std::string GetModuleName() const override { return "TimeIntegrityGuard"; }

        void SetThreatCallback(ThreatCallback callback) override;

    private:
        // حلقة الفحص المستمرة
        void MonitorLoop();

        // دوالك الأصلية الرائعة (أصبحت داخل الكلاس)
        bool IsTimeFlowBroken();
        bool GetLastShutdownTime(ULARGE_INTEGER* shutdownTime);
        bool IsInternetTimeTampered();
        ULONGLONG TimeToUInt64(const SYSTEMTIME& st);

        std::thread m_monitorThread;
        std::atomic<bool> m_isRunning;
        ThreatCallback m_threatCallback;
   
        ULONGLONG m_startupTicks; // لحفظ نبضات المعالج عند الفتح
        ULONGLONG m_startupTime;  // لحفظ ساعة الويندوز عند الفتح
    };
}
