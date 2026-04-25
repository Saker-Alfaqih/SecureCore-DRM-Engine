#include "../include/SecureCore.h"
#include "Core/SecureCoreEngine.h"
#include <windows.h>
#include <iostream>
#include <cstring>

using namespace SecureCore;

// =========================================================
// 🛡️ الوكيل المدرع (The Armored Proxy)
// =========================================================

// تعريف شكل الدالة الآمنة التي سيتم تمريرها من C# (تقبل أرقاماً فقط)
typedef void(__stdcall* SafeCSharpCallback)(int threatLevel, int threatCategory);

// المؤشر العام الذي سيحتفظ بالدالة القادمة من C#
SafeCSharpCallback g_CSharpCallback = nullptr;

// الدالة الداخلية التي تتخاطب مع C++ وتترجم البيانات بأمان إلى C#
void __stdcall InternalThreatCallback(const SecureCore::ThreatEvent& event) {
    if (!g_CSharpCallback) return;

    // 🛡️ حماية قصوى: نبتلع أي خطأ لمنع انهيار C++
    try {
        int safeLevel = static_cast<int>(event.level);
        int safeCategory = static_cast<int>(event.category);

        // إرسال الأرقام فقط إلى واجهة C# الواهنة
        g_CSharpCallback(safeLevel, safeCategory);
    }
    catch (...) {
        // فشل الاتصال؟ ابق صامتاً ولا تنهار.
    }
}

// =========================================================
// دوال النظام والهوية والتسلسل الصارم (Zero-Trust Boot)
// =========================================================

// نستقبل الدالة الآمنة (التي تستخدم أرقاماً) من C#
SC_API int __cdecl SC_Initialize(SafeCSharpCallback callback) {
    try {
        // 1. ربط الرادار (الوكيل المدرع) أولاً
        if (callback != nullptr) {
            g_CSharpCallback = callback; // حفظ المؤشر القادم من C#
            // نربط محرك الحماية بالوكيل الداخلي الخاص بنا
            SecureCoreEngine::GetInstance().RegisterThreatCallback(&InternalThreatCallback);
        }

        // 2. إطلاق تسلسل الإقلاع الصارم (حماية -> فحص -> تشفير)
        return (int)SecureCoreEngine::GetInstance().InitSystem();
    }
    catch (...) { return (int)SC_Result::ERR_UNKNOWN; }
}


SC_API int __cdecl SC_GetHardwareID(char* buffer, int size) {
    return (int)SecureCoreEngine::GetInstance().GetHardwareID(buffer, size);
}

// =========================================================
// دوال فتح وقراءة الملفات (Video/Audio)
// =========================================================

SC_API void* __cdecl SC_File_Open(const wchar_t* path, uint8_t* key, int tokenSize, uint8_t* iv, uint64_t offset, uint64_t len) {
    return SecureCoreEngine::GetInstance().File_Open(path, key, tokenSize, iv, offset, len);
}


SC_API int __cdecl SC_File_Read(void* opaque, uint8_t* buf, unsigned int len) {
    return SecureCoreEngine::GetInstance().File_Read(opaque, buf, len);
}

SC_API int __cdecl SC_File_Seek(void* opaque, uint64_t offset) {
    return SecureCoreEngine::GetInstance().File_Seek(opaque, offset);
}

SC_API void __cdecl SC_File_Close(void* opaque) {
    SecureCoreEngine::GetInstance().File_Close(opaque);
}

// =========================================================
// دوال التشفير الخاص بالفهرس (Header/Metadata)
// =========================================================

SC_API void* __cdecl SC_HeaderCrypto_Init(uint8_t* keyToken, int tokenSize) {
    return SecureCoreEngine::GetInstance().HeaderCrypto_Init(keyToken, tokenSize);
}

SC_API bool __cdecl SC_HeaderCrypto_Process(void* ctxPtr, uint8_t* data, int length, uint8_t* iv, long long offset) {
    return SecureCoreEngine::GetInstance().HeaderCrypto_Process(ctxPtr, data, length, iv, offset);
}

SC_API void __cdecl SC_HeaderCrypto_Close(void* opaque) {
    SecureCoreEngine::GetInstance().HeaderCrypto_Close(opaque);
}

// =========================================================
// دوال إدارة الرخص (Licenses)
// =========================================================

SC_API int __cdecl SC_StoreLicense(const char* contentId, const char* keyHex) {
    return (int)SecureCoreEngine::GetInstance().ImportLicense(contentId, keyHex);
}

SC_API int __cdecl SC_GetDecryptedKey(const char* contentId, uint8_t* outKeyBuffer, int size, int* outTokenSize) {
    return SecureCoreEngine::GetInstance().GetDecryptedKeyToBuffer(contentId, outKeyBuffer, size, outTokenSize);
}
SC_API int __cdecl  SC_ClearLicenseKey() {
    return (int)SecureCoreEngine::GetInstance().ClearLicenseKey();
}


// =========================================================
// دوال العلامة المائية للـ Video
// =========================================================

SC_API void __cdecl SC_Set_Watermark_Config(void* opaque, int vidW, int vidH, int wmW, int wmH, uint8_t* pixelData, int mode) {
    SecureCoreEngine::GetInstance().Set_Watermark_Config(opaque, vidW, vidH, wmW, wmH, pixelData, mode);
}

SC_API void __cdecl SC_Apply_Watermark(void* opaque, uint8_t* frameBuffer, int stride) {
    SecureCoreEngine::GetInstance().Apply_Watermark(opaque, frameBuffer, stride);
}

// =========================================================
// دوال محرك الـ PDF
// =========================================================

SC_API void __cdecl SC_PDF_Init() {
    SecureCoreEngine::GetInstance().PDF_Init();
}

SC_API void __cdecl SC_PDF_Shutdown() {
    SecureCoreEngine::GetInstance().PDF_Shutdown();
}

SC_API int __cdecl SC_GetPageCount(void* fileCtx, unsigned long fileLength) {
    return SecureCoreEngine::GetInstance().GetPageCount(fileCtx, fileLength);
}

SC_API bool __cdecl SC_GetPageSize(void* fileCtx, unsigned long fileLength, int pageIndex, double* width, double* height) {
    return SecureCoreEngine::GetInstance().GetPageSize(fileCtx, fileLength, pageIndex, width, height);
}

SC_API bool __cdecl SC_RenderPDFPage_Secure(void* fileCtx, int pageIndex, int width, int height, void* outBuffer, const wchar_t* watermark) {
    return SecureCoreEngine::GetInstance().RenderPDFPage_Secure(fileCtx, pageIndex, width, height, outBuffer, watermark);
}


// -----------------------------------------------------------------------------
// 🔥🔥🔥 قسم محرك الحماية الشاملة (SecureCore Protection API) 🔥🔥🔥
// -----------------------------------------------------------------------------

// 3. حماية نافذة معينة (تُستدعى عند فتح فيديو جديد، مرر لها مقبض نافذة مشغل الفيديو)
SC_API int __cdecl SC_Security_ProtectWindow(HWND hwnd) {
    return (int)SecureCoreEngine::GetInstance().ProtectContentWindow(hwnd);
}

// 4. إيقاف حماية النافذة (تُستدعى عند إغلاق الفيديو)
SC_API int __cdecl SC_Security_UnprotectWindow() {
    return (int)SecureCoreEngine::GetInstance().UnprotectContentWindow();
}

// 6. الإغلاق الشامل والعميق (يطفئ الحماية والتشفير وقاعدة البيانات معاً)
SC_API void __cdecl SC_Full_Shutdown() {
    SecureCoreEngine::GetInstance().Shutdown();
}


// 8. جلب حالة النظام الحالية (آمن، تحذير، مخترق)
//SC_API int __cdecl SC_Security_GetSystemStatus() {
//    return (int)SecureCoreEngine::GetInstance().GetSystemStatus();
//}
//
//// 9. جلب إحصائيات الحماية بصيغة JSON
//SC_API int __cdecl SC_Security_GetStatistics(char* buffer, int maxLength) {
//    try {
//        if (!buffer || maxLength <= 0) return 0;
//        std::string stats = SecureCoreEngine::GetInstance().GetStatistics();
//
//        if (stats.length() >= (size_t)maxLength) return 0; // إذا كان الـ Buffer صغيراً جداً
//
//        strcpy_s(buffer, maxLength, stats.c_str());
//        return (int)stats.length();
//    }
//    catch (...) { return 0; }
//}
