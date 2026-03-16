#include "HWIDGenerator.h"

#include "../Crypto/CryptoWrapper.h" // نفترض وجود هذا الملف حسب الهيكلية

// إذا لم تكن قد أنشأت CryptoWrapper بعد، يمكنك استخدام مكتبة هاش خارجية هنا
// ولكن سأكتب الكود بناءً على التكامل مع CryptoWrapper

namespace SecureCore {


        std::string HWIDGenerator::GenerateMachineFingerprint() {
            std::string rawID = "";
           
            // ---------------------------------------------------------
            // الخطوة 1: محاولة استخدام TPM (الأولوية القصوى)
            // ---------------------------------------------------------
            TpmKeyProvider tpm;
            bool tpmSuccess = false;

            // نتحقق أولاً هل الـ TPM متاح في النظام؟
            if (tpm.CheckAvailability() == TpmStatus::Available) {
                // نحاول الاتصال
                if (tpm.Connect()) {
                    // نتحقق مما إذا كان TPM وهمياً (اختياري، حسب سياستك الأمنية)
                    // هنا سنقبله، لكن يمكن رفضه إذا أردت: if (!tpm.IsVirtualTPM()) ...

                    // جلب المفتاح الفريد (Endorsement Key Public)
                    std::string ekPub = tpm.GetEndorsementKeyPub();

                    // التأكد من أن القيمة الراجعة ليست رسالة خطأ
                    if (!ekPub.empty() && ekPub.find("ERROR") == std::string::npos) {
                        rawID = ekPub;
                     
                        tpmSuccess = true;
                    }

                    tpm.Disconnect();
                }
            }

            // ---------------------------------------------------------
            // الخطوة 2: الخطة البديلة (Legacy Components)
            // ---------------------------------------------------------
            // ننفذ هذا فقط إذا فشل الـ TPM أو لم يكن موجوداً
            if (!tpmSuccess) {
                DeviceFingerprintExtractor legacyExtractor;
                rawID = legacyExtractor.GenerateMachineID(); // (CPU + HDD + BIOS)
               
            }

            // ---------------------------------------------------------
            // الخطوة 3: التشفير النهائي (Hashing & Salting)
            // ---------------------------------------------------------
            // لا نرجع القيم الخام أبداً (لأسباب أمنية وجمالية)
            return HashFingerprint(rawID);
        }

        std::string HWIDGenerator::HashFingerprint(const std::string& rawData) {
            // 1. ندمج البادئة + البيانات الخام + الملح السري
            // البادئة (Prefix) مهمة جداً لمنع التصادم بين مفاتيح TPM ومفاتيح Legacy
            std::string combined = rawData + APP_SALT;

            // 2. نرسلها لوحدة التشفير لإنتاج SHA-256
            // هذه الدالة موجودة في CryptoWrapper حسب هيكليتنا
            return CryptoWrapper::ComputeSHA256(combined);
        }

    
}