#include "MemoryProtectionLayer.h"
#include "../../Common/SecureCoreConfig.h"
#include <windows.h> 

namespace SecureCore {

    // =========================================================================
    // 🛡️ غرف العزل الآمنة 
    // =========================================================================

    static bool SafeVirtualLock(void* address, size_t size) {
        if (!address || size == 0) return false;
        __try {
            return VirtualLock(address, size) != 0;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
    }

    static bool SafeVirtualUnlock(void* address, size_t size) {
        if (!address || size == 0) return false;
        __try {
            return VirtualUnlock(address, size) != 0;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
    }

    static void SafeZeroMemoryFast(void* data, size_t size) {
        if (!data || size == 0) return;
        __try {
            SecureZeroMemory(data, size);
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }

    // =========================================================================

    MemoryProtectionLayer::MemoryProtectionLayer()
        : ProtectionModuleBase("MemoryProtectionLayer") {
    }

    MemoryProtectionLayer::~MemoryProtectionLayer() {
        Shutdown();
    }

    ResultCode MemoryProtectionLayer::Initialize() {
        return ResultCode::Success;
    }

    ResultCode MemoryProtectionLayer::Start() {
        m_active.store(true);
        return ResultCode::Success;
    }

    ResultCode MemoryProtectionLayer::Stop() {
        m_active.store(false);
        return ResultCode::Success;
    }

    ResultCode MemoryProtectionLayer::Shutdown() {
        Stop();
        return ResultCode::Success;
    }

    // 🛡️ الأداة 1: تدمير البيانات من الذاكرة العشوائية بلا رجعة
    void MemoryProtectionLayer::SecureZeroMemory(void* data, size_t size) {
        SafeZeroMemoryFast(data, size);
    }

    // 🛡️ الأداة 2: قفل الذاكرة لمنع انتقال المفاتيح إلى القرص الصلب (Pagefile.sys)
    ResultCode MemoryProtectionLayer::LockMemory(void* address, size_t size) {
        if (!address || size == 0) return ResultCode::InvalidParameter;

        if (SafeVirtualLock(address, size)) {
            return ResultCode::Success;
        }
        return ResultCode::SystemError;
    }

    // 🛡️ الأداة 3: تحرير الذاكرة بعد الانتهاء منها
    ResultCode MemoryProtectionLayer::UnlockMemory(void* address, size_t size) {
        if (!address || size == 0) return ResultCode::InvalidParameter;

        if (SafeVirtualUnlock(address, size)) {
            return ResultCode::Success;
        }
        return ResultCode::SystemError;
    }



} // namespace SecureCore