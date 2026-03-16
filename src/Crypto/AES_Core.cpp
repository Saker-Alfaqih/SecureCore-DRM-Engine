#include "AES_Core.h"
#include <stdio.h>

// =========================================================
// 1. دالة توليد الأرقام العشوائية الآمنة (GenerateRandomBytes_Core)
// الوظيفة: تستخدم لتوليد IV (متجه التهيئة) أو Salt بشكل لا يمكن تخمينه.
// =========================================================
bool GenerateRandomBytes_Core(uint8_t* buffer, int size) {
    // نستخدم دالة النظام (Windows CNG) للحصول على عشوائية عالية الجودة.
    // العلم BCRYPT_USE_SYSTEM_PREFERRED_RNG يضمن استخدام أفضل مولد متاح في النظام.
    NTSTATUS status = BCryptGenRandom(NULL, buffer, size, BCRYPT_USE_SYSTEM_PREFERRED_RNG);

    // إرجاع true إذا تمت العملية بنجاح.
    return BCRYPT_SUCCESS(status);
}

// =========================================================
// 2. دالة تهيئة سياق التشفير (InitAES_Core)
// الوظيفة: تجهيز مكتبة Windows CNG للبدء في تشفير/فك تشفير AES.
// =========================================================
AES_Context* InitAES_Core(uint8_t* keyRaw) {
    // إنشاء كائن جديد لحفظ حالة التشفير
    AES_Context* ctx = new AES_Context();
    ctx->hAlg = NULL;
    ctx->hKey = NULL;
    NTSTATUS status = 0;

    // خطوة 1: فتح مزود الخوارزمية (Algorithm Provider) واختيار AES.
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&ctx->hAlg, BCRYPT_AES_ALGORITHM, MS_PRIMITIVE_PROVIDER, 0))) {
        delete ctx; return nullptr; // فشل فتح المزود
    }

    // خطوة 2: ضبط وضع التشفير (Chaining Mode) على ECB.
    // ملاحظة هامة: نختار ECB هنا لأننا سنقوم بتنفيذ منطق CTR (العداد) يدوياً في دالة المعالجة.
    // لو اخترنا CTR هنا، سيقوم ويندوز بإدارة العداد، لكننا نريد التحكم الكامل لدعم Seek.
    if (!BCRYPT_SUCCESS(BCryptSetProperty(ctx->hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_ECB, sizeof(BCRYPT_CHAIN_MODE_ECB), 0))) {
        BCryptCloseAlgorithmProvider(ctx->hAlg, 0); delete ctx; return nullptr;
    }

    // خطوة 3: حساب حجم الذاكرة المطلوبة للكائن (Key Object) داخل نظام ويندوز.
    DWORD cbKeyObject = 0, cbData = 0;
    BCryptGetProperty(ctx->hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&cbKeyObject, sizeof(DWORD), &cbData, 0);
    ctx->keyObject.resize(cbKeyObject); // حجز الذاكرة اللازمة

    // خطوة 4: توليد مفتاح التشفير (Symmetric Key) من المفتاح الخام (keyRaw).
    // الرقم 16 هنا يعني AES-128 (إذا أردت AES-256 يجب تغييرها لـ 32).
    if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(ctx->hAlg, &ctx->hKey, ctx->keyObject.data(), cbKeyObject, keyRaw, 16, 0))) {
        BCryptCloseAlgorithmProvider(ctx->hAlg, 0); delete ctx; return nullptr;
    }

    // إرجاع السياق الجاهز للاستخدام
    return ctx;
}

// =========================================================
// 3. دالة التنظيف (CleanupAES_Core)
// الوظيفة: تحرير الذاكرة وإغلاق المقابض (Handles) بعد الانتهاء لمنع تسريب الذاكرة.
// =========================================================
void CleanupAES_Core(AES_Context* ctx) {
    if (ctx) {
        // تدمير مقبض المفتاح
        if (ctx->hKey) BCryptDestroyKey(ctx->hKey);
        // إغلاق مزود الخوارزمية
        if (ctx->hAlg) BCryptCloseAlgorithmProvider(ctx->hAlg, 0);
        // حذف الكائن نفسه
        delete ctx;
    }
}

// =========================================================
// 4. دالة المعالجة الأساسية (ProcessChunk_Core) - تطبيق وضع CTR
// الوظيفة: تقوم بتشفير أو فك تشفير جزء من البيانات (Chunk) بناءً على موقعه في الملف.
// =========================================================
bool ProcessChunk_Core(AES_Context* ctx, uint8_t* data, int length, uint8_t* iv, long long fileOffset) {
    // التأكد من أن السياق والمفتاح صالحان
    if (!ctx || !ctx->hKey) return false;

    uint8_t counter_block[16]; // لتخزين العداد الحالي (IV + Counter)
    uint8_t keystream[16];     // لتخزين نتيجة تشفير العداد
    ULONG resultLen = 0;

    // -----------------------------------------------------
    // أ. حساب قيمة العداد الأولية بناءً على موقع الملف (offset)
    // -----------------------------------------------------
    // بما أن كل بلوك 16 بايت، نقسم الإزاحة على 16 لنعرف رقم البلوك
    long long blockIndex = fileOffset / 16;

    // نسخ الـ IV الأصلي إلى كتلة العداد كنقطة بداية
    memcpy(counter_block, iv, 16);

    // إضافة blockIndex إلى العداد (Big-Endian Addition)
    // هذا الجزء يضمن أن العداد صحيح حتى لو قفزنا (Seek) لوسط الملف
    long long tempIndex = blockIndex;

    // حلقة لجمع الرقم (blockIndex) مع مصفوفة البايتات (counter_block)
    for (int i = 15; i >= 0; i--) {
        if (tempIndex == 0) break; // تحسين: الخروج إذا انتهت عملية الجمع

        // جمع البايت الحالي مع ما تبقى من الاندكس
        long long sum = (long long)counter_block[i] + (tempIndex & 0xFF);

        counter_block[i] = (uint8_t)sum; // تحديث البايت
        tempIndex = (tempIndex >> 8) + (sum >> 8); // نقل الفائض (Carry) للبايت التالي
    }

    // تحديد مكاننا داخل البلوك الواحد (هل نحن في بدايته أم في منتصفه؟)
    int byteOffset = fileOffset % 16;
    int processed = 0; // عدد البايتات التي تمت معالجتها

    // -----------------------------------------------------
    // ب. حلقة المعالجة (تشفير/فك تشفير البيانات)
    // -----------------------------------------------------
    while (processed < length) {
        // نسخ العداد الحالي لتشفيره (لأن التشفير يعدل البيانات)
        memcpy(keystream, counter_block, 16);

        // تشفير العداد باستخدام AES-ECB لإنتاج "تدفق المفتاح" (Keystream)
        if (!BCRYPT_SUCCESS(BCryptEncrypt(ctx->hKey, keystream, 16, NULL, NULL, 0, keystream, 16, &resultLen, 0))) {
            return false;
        }

        // تحديد كم بايت سنعالج في هذه الدورة (أقصى حد 16 بايت)
        // إذا كنا في أول دورة، نبدأ من byteOffset. في الدورات التالية نبدأ من 0.
        int streamPos = (processed == 0) ? byteOffset : 0;
        // حجم البيانات المتبقية للمعالجة في هذا البلوك
        int chunkSize = (length - processed > (16 - streamPos)) ? (16 - streamPos) : (length - processed);

        // عملية XOR: هي جوهر وضع CTR (البيانات ^ تدفق المفتاح)
        for (int i = 0; i < chunkSize; i++) {
            data[processed + i] ^= keystream[streamPos + i];
        }

        // زيادة العداد (Increment Counter) للبلوك القادم
        // يتم هذا فقط إذا انتهينا من البلوك الحالي بالكامل (وصلنا للنهاية 16)
        if (chunkSize + streamPos == 16) {
            for (int i = 15; i >= 0; i--) {
                // زيادة البايت، وإذا حدث فائض (Overflow) يستمر للحلقة التالية
                if (++counter_block[i] != 0) break;
            }
            byteOffset = 0; // تصفير الإزاحة للدورات القادمة
        }
        processed += chunkSize; // تحديث العداد الكلي للمعالجة
    }
    return true;
}