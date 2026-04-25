#include "VaultManager.h"
#include "../Hardware/HWIDGenerator.h"
#include "../Crypto/CryptoWrapper.h"
#include <filesystem>
#include <iostream>
#include <shlobj.h> // للحصول على مسار ProgramData في ويندوز

namespace fs = std::filesystem;

namespace SecureCore {
  
        // تهيئة الـ Singleton
        VaultManager& VaultManager::GetInstance() {
            static VaultManager instance;
            return instance;
        }

        VaultManager::VaultManager() : db_handle(nullptr) {}

        VaultManager::~VaultManager() {
            Shutdown();
        }

        // ---------------------------------------------------------
        // دوال المسار والمفاتيح (Infrastructure)
        // ---------------------------------------------------------
        std::string VaultManager::GetDBPath() {
            //  يجب التخزين في ProgramData\Locklizard\PDCViewer
            char path[MAX_PATH];
            if (SUCCEEDED(SHGetFolderPathA(NULL, CSIDL_COMMON_APPDATA, NULL, 0, path))) {
                fs::path fullPath = fs::path(path) / "Locklizard" / "PDCViewer";

                // إنشاء المجلد إذا لم يكن موجوداً
                if (!fs::exists(fullPath)) {
                    fs::create_directories(fullPath);
                }

                return (fullPath / DB_FILENAME).string();
            }
            return DB_FILENAME; // Fallback
        }

        std::string VaultManager::DeriveKey() {
            // [cite: 165] اشتقاق مفتاح التشفير من بصمة الجهاز
            
           
            return HWIDGenerator::GenerateMachineFingerprint();
        }

 // ---------------------------------------------------------
// التهيئة والشفاء الذاتي (Initialization & Self-Healing)
// ---------------------------------------------------------
        SC_Result VaultManager::Initialize() {
            std::lock_guard<std::recursive_mutex> lock(db_mutex);

            if (db_handle) return SC_Result::SUCCESS; // مفتوح مسبقاً

            // 1. تحديد المسار والمفتاح
            db_path = GetDBPath();
            std::string key = DeriveKey(); // مفترض أن هذه الدالة ترجع المفتاح كنص

            // 2. محاولة فتح قاعدة البيانات
            int rc = sqlite3_open(db_path.c_str(), &db_handle);

            if (rc == SQLITE_OK) {

                // -----------------------------------------------------------------
                // 🔥 إضافة SQLCipher: تعيين المفتاح فوراً بعد الفتح 🔥
                // -----------------------------------------------------------------
                // نستخدم sqlite3_key بدلاً من PRAGMA لأنها الدالة الأصلية للمكتبة
                sqlite3_key(db_handle, key.c_str(), (int)key.length());

                // 3. التحقق من سلامة الملف والمفتاح
                // نحاول قراءة جدول النظام، إذا كان الملف مشفراً والمفتاح خطأ، ستفشل هذه العملية
                char* errMsg = nullptr;
                rc = sqlite3_exec(db_handle, "SELECT count(*) FROM sqlite_master;", NULL, NULL, &errMsg);

                if (rc != SQLITE_OK) {
                    // تنظيف رسالة الخطأ لتجنب تسرب الذاكرة
                    if (errMsg) sqlite3_free(errMsg);

                    // -------------------------------------------------------------
                    // الشفاء الذاتي: الملف تالف أو المفتاح تغير -> إعادة إنشاء
                    // -------------------------------------------------------------
                    Shutdown(); // إغلاق المقبض الحالي

                    // استخدام try-catch لتجنب توقف البرنامج إذا فشل الحذف
                    try {
                        if (std::filesystem::exists(db_path)) {
                            std::filesystem::remove(db_path);
                        }
                    }
                    catch (...) {}

                    // إعادة المحاولة (Re-open)
                    rc = sqlite3_open(db_path.c_str(), &db_handle);

                    if (rc == SQLITE_OK) {
                        // يجب إعادة تعيين المفتاح مرة أخرى للملف الجديد
                        sqlite3_key(db_handle, key.c_str(), (int)key.length());
                    }
                }
            }

            if (rc != SQLITE_OK) {
                // في حال فشل الفتح حتى بعد المحاولات
                Shutdown();
                return SC_Result::ERR_DB_CORRUPT;
            }

            // 4. إنشاء الجداول (Create Schema)
            // ملاحظة: هذه الدالة ستعمل الآن على قاعدة بيانات مشفرة تلقائياً
            if (!CreateSchema()) {
                Shutdown();
                return SC_Result::ERR_DB_CORRUPT;
            }

            return SC_Result::SUCCESS;
        }




        // ---------------------------------------------------------
 // إنشاء هيكلية قاعدة البيانات (تم التعديل: جدول واحد للمفاتيح فقط)
 // ---------------------------------------------------------
        bool VaultManager::CreateSchema() {
            // تم حذف جداول MetaData و AccessLogs
            // تم تقليص جدول Licenses ليحتوي فقط على المعرف والمفتاح المشفر
            const char* sql = R"(
        CREATE TABLE IF NOT EXISTS Licenses (
            ContentID TEXT PRIMARY KEY,
            EncryptedKey BLOB
        );
    )";

            char* errMsg = nullptr;
            // تنفيذ الاستعلام
            int rc = sqlite3_exec(db_handle, sql, NULL, NULL, &errMsg);

            if (rc != SQLITE_OK) {
                // يفضل طباعة الخطأ في وضع الـ Debug لمعرفة السبب
                // std::cerr << "SQL Error: " << errMsg << std::endl;
                sqlite3_free(errMsg);
                return false;
            }
            return true;
        }

        // ---------------------------------------------------------
        // تخزين المفتاح فقط (تم التعديل: تجاهل باقي التفاصيل)
        // ---------------------------------------------------------
      

        void VaultManager::Shutdown() {
            std::lock_guard<std::recursive_mutex> lock(db_mutex);
            if (db_handle) {
                sqlite3_close(db_handle);
                db_handle = nullptr;
            }
        }


        // ---------------------------------------------------------
        // إدارة التراخيص (License Management)
        // ---------------------------------------------------------
        SC_Result VaultManager::StoreLicense(const LicenseInfo& license) {
            std::lock_guard<std::recursive_mutex> lock(db_mutex);
            if (!db_handle) return SC_Result::ERR_NOT_INITIALIZED;

            // تم تعديل الاستعلام ليخزن فقط ContentID و EncryptedKey
            const char* sql = "INSERT OR REPLACE INTO Licenses (ContentID, EncryptedKey) VALUES (?, ?);";
            sqlite3_stmt* stmt;

            if (sqlite3_prepare_v2(db_handle, sql, -1, &stmt, NULL) != SQLITE_OK) return SC_Result::ERR_DB_CORRUPT;

            // تحويل المفتاح (Hex String) إلى Bytes للتخزين
            auto keyBytes = CryptoWrapper::HexToBytes(license.encryptedKey);

            // ربط المتغيرات (Binding)
            sqlite3_bind_text(stmt, 1, license.contentId.c_str(), -1, SQLITE_STATIC);
            sqlite3_bind_blob(stmt, 2, keyBytes.data(), (int)keyBytes.size(), SQLITE_STATIC);

            // ملاحظة: لم نعد نربط ExpiryDate أو الصلاحيات لأننا لا نخزنها هنا

            int rc = sqlite3_step(stmt);
            sqlite3_finalize(stmt);

            return (rc == SQLITE_DONE) ? SC_Result::SUCCESS : SC_Result::ERR_DB_CORRUPT;
        }

        // ---------------------------------------------------------
        // استرجاع المفتاح فقط
        // ---------------------------------------------------------
        SC_Result VaultManager::GetLicense(const std::string& contentId, LicenseInfo& outLicense) {
            std::lock_guard<std::recursive_mutex> lock(db_mutex);
            if (!db_handle) return SC_Result::ERR_NOT_INITIALIZED;

            // استعلام لجلب المفتاح المشفر فقط
            const char* sql = "SELECT EncryptedKey FROM Licenses WHERE ContentID = ?;";
            sqlite3_stmt* stmt;

            if (sqlite3_prepare_v2(db_handle, sql, -1, &stmt, NULL) != SQLITE_OK) return SC_Result::ERR_DB_CORRUPT;

            sqlite3_bind_text(stmt, 1, contentId.c_str(), -1, SQLITE_STATIC);

            SC_Result result = SC_Result::ERR_LICENSE_NOT_FOUND;

            if (sqlite3_step(stmt) == SQLITE_ROW) {
                outLicense.contentId = contentId;

                // استخراج المفتاح (BLOB)
                const unsigned char* blob = (const unsigned char*)sqlite3_column_blob(stmt, 0);
                int size = sqlite3_column_bytes(stmt, 0);

                // تحويل الـ Blob إلى Hex String لإعادته للكود
                std::vector<unsigned char> keyVec(blob, blob + size);
                outLicense.encryptedKey = CryptoWrapper::BytesToHex(keyVec);

                // القيم الأخرى في الهيكل (مثل ExpiryDate) ستظل بقيمها الافتراضية
                // لأن C++ لم يعد مسؤولاً عن التحقق منها، C# قام بذلك مسبقاً

                result = SC_Result::SUCCESS;
            }

            sqlite3_finalize(stmt);
            return result;
        }

        SC_Result VaultManager::ClearAllLicenses() {
            std::lock_guard<std::recursive_mutex> lock(db_mutex);
            if (!db_handle) return SC_Result::ERR_NOT_INITIALIZED;

            char* errMsg = nullptr;
            // مسح جميع الصفوف من جدول الرخص
            int rc = sqlite3_exec(db_handle, "DELETE FROM Licenses;", NULL, NULL, &errMsg);

            if (rc != SQLITE_OK) {
                if (errMsg) sqlite3_free(errMsg);
                return SC_Result::ERR_DB_CORRUPT;
            }
            return SC_Result::SUCCESS;
        }

    
}