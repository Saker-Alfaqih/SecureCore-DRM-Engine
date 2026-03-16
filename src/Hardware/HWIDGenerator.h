#pragma once
#pragma once
#include <string>

// نضمن الملفات التي رفعتها أنت لكي نستخدمها
#include "DeviceFingerprintExtractor.h"
#include "TpmKeyProvider.h"
#include "Common/SecureCoreTypes.h"


namespace SecureCore {
 
       class HWIDGenerator {
        public:
            // الدالة الوحيدة التي يحتاجها العالم الخارجي
            // تقوم بكل العمليات المعقدة وترجع نصاً مشفراً جاهزاً (SHA-256 Hash)
            static std::string GenerateMachineFingerprint();

        private:
            // دالة مساعدة لدمج البيانات مع الملح وتشفيرها
            static std::string HashFingerprint(const std::string& rawData);
        };

    
}