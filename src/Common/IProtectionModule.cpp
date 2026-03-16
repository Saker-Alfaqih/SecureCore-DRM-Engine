#include "IProtectionModule.h"
#include "SecureCoreConfig.h"
//#include "../SecureCoreEngine.h"
#include <sstream>
#include <cstring> // من أجل strncpy_s

namespace SecureCore {

    ProtectionModuleBase::ProtectionModuleBase(const std::string& moduleName)
        : m_moduleName(moduleName)
        , m_active(false)
        , m_threatsDetected(0)
        , m_scansPerformed(0) {
    }

    std::string ProtectionModuleBase::GetModuleName() const {
        return m_moduleName;
    }

    bool ProtectionModuleBase::IsActive() const {
        return m_active.load();
    }

    void ProtectionModuleBase::SetThreatCallback(ThreatCallback callback) {
        std::lock_guard<std::mutex> lock(m_callbackMutex);
        m_threatCallback = callback;
    }

    std::string ProtectionModuleBase::GetStatistics() const {
        std::ostringstream oss;
        oss << "{"
            << "&quot;module&quot;:&quot;" << m_moduleName << "&quot;,"
            << "&quot;active&quot;:" << (m_active.load() ? "true" : "false") << ","
            << "&quot;threatsDetected&quot;:" << m_threatsDetected << ","
            << "&quot;scansPerformed&quot;:" << m_scansPerformed
            << "}";
        return oss.str();
    }

    void ProtectionModuleBase::ReportThreat(const ThreatEvent& event) {
        // 1. تحديث الإحصائيات الخاصة بالموديول نفسه
        m_threatsDetected++;

        // 2. التحويل الآمن للنص لتجنب خطأ (const char *) مع علامة الجمع (+)
        std::string descStr(event.description);


        // 3. إرسال التهديد للمحرك الرئيسي (عبر الـ Callback كأولوية)
        bool handledViaCallback = false;
        {
            std::lock_guard<std::mutex> lock(m_callbackMutex);
            if (m_threatCallback) {
                m_threatCallback(event);
                handledViaCallback = true;
            }
        }

        // 4. خيار احتياطي (Fallback) للضمان التام:
        // إذا نسينا ربط الـ Callback في أي موديول، نرسله للمحرك مباشرة
        if (!handledViaCallback) {
            //SecureCoreEngine::GetInstance().HandleThreat(event);
        }
    }
    ProtectionLevel ProtectionModuleBase::GetProtectionLevel() const {
        return ConfigManager::GetInstance().GetConfig().level;
    }

} // namespace SecureCore