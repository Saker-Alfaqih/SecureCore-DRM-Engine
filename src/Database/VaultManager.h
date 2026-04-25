#pragma once

#include <string>
#include <vector>
#include <memory>
#include <mutex>

// نستخدم واجهة SQLite3 (التي ستكون مرتبطة بمكتبة SQLCipher)
#ifndef SQLITE_HAS_CODEC
#define SQLITE_HAS_CODEC
#endif
#include <sqlcipher/sqlite3.h> 

#include "Common/SecureCoreTypes.h"

namespace SecureCore {

        class VaultManager {
        public:
            // تطبيق نمط Singleton لضمان اتصال واحد فقط بالقاعدة
            static VaultManager& GetInstance();

            // منع النسخ
            VaultManager(const VaultManager&) = delete;
            void operator=(const VaultManager&) = delete;

            // =========================================================
            // 1. التهيئة والصيانة (Initialization & Maintenance)
            // =========================================================
            // تهيئة الخزنة: إنشاء المسار، فتح القاعدة، تطبيق التشفير
            // تغطي المتطلبات: [FR-Init-1], [FR-Init-2], [SR-Key-2]
            SC_Result Initialize();

            // إغلاق الاتصال بأمان
            void Shutdown();

        

            // =========================================================
            // 2. إدارة التراخيص (License Management)
            // =========================================================
            // حفظ رخصة جديدة
            // تغطي المتطلبات: [FR-7.1], [SR-Key-4]
            SC_Result StoreLicense(const LicenseInfo& license);

            // البحث عن رخصة باستخدام معرف المحتوى
            SC_Result GetLicense(const std::string& contentId, LicenseInfo& outLicense);

            // حذف رخصة (عند انتهاء الصلاحية أو بطلب الخادم)
            SC_Result RevokeLicense(const std::string& contentId);
            SC_Result ClearAllLicenses();

        private:
            VaultManager();
            ~VaultManager();

            sqlite3* db_handle;
            std::recursive_mutex db_mutex; // لمنع تضارب الخيوط (Thread Safety)
            std::string db_path;

            // دوال داخلية مساعدة
            std::string GetDBPath(); // تحديد مسار ProgramData
            std::string DeriveKey(); // اشتقاق مفتاح التشفير من البصمة
            bool CreateSchema();     // بناء الجداول

  
        };

    
}