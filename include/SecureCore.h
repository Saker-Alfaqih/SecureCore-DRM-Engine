
#pragma once
#include <cstdint>
#include <stdio.h>   // <--- 1. ضروري جداً لتعريف FILE
#include <stdint.h>  // <--- 2. ضروري لتعريف uint64_t

#ifndef SECURE_CORE_API_H
#define SECURE_CORE_API_H

// =============================================================
// تعريف للتصدير والاستيراد (Cross-Platform / Windows specific)
// =============================================================
#ifdef _WIN32
#include <windows.h> // <--- 3. ضروري جداً لتعريف HWND
#ifdef SECURE_CORE_EXPORTS
#define SC_API __declspec(dllexport)
#else
#define SC_API __declspec(dllimport)
#endif
#else
#define SC_API
#define HWND void* // للعمل على منصات أخرى إن وجدت مستقبلاً
#endif

// استخدام C Linkage لضمان عدم تغيير الأسماء وتسهيل الاستدعاء من C#
extern "C" {

    // =============================================================
    // 🛡️ تعريفات الكولباك (Callbacks)
    // =============================================================
    // الدالة الآمنة التي سيتم تمريرها من C# لاستلام الإنذارات (أرقام فقط)
    typedef void(__stdcall* SafeCSharpCallback)(int threatLevel, int threatCategory);

    typedef void (*VideoCallback)(int width, int height, const uint8_t* data, int stride);


    // =============================================================
    // 1. الإدارة والتهيئة (Initialization & Zero-Trust Boot)
    // =============================================================

    // تهيئة النظام: تفحص البيئة، تربط دالة الإنذار، وتنشئ قاعدة البيانات إذا كانت البيئة آمنة
    SC_API int __cdecl SC_Initialize(SafeCSharpCallback callback);


    // =============================================================
    // 2. الهوية والتراخيص (Identity & Licensing)
    // =============================================================

    // الحصول على بصمة الجهاز (تكتب في buffer)
    SC_API int __cdecl SC_GetHardwareID(char* buffer, int size);

    // دوال التراخيص الجديدة المشفرة
    SC_API int __cdecl SC_StoreLicense(const char* contentId, const char* keyHex);
    SC_API int __cdecl SC_GetDecryptedKey(const char* contentId, uint8_t* outKeyBuffer, int size, int* outTokenSize);
    SC_API int __cdecl  SC_ClearLicenseKey();

    

    // =============================================================
    // 3. تشغيل المحتوى (Playback - Video/Audio)
    // =============================================================

    // Open: يفتح الملف ويجهز السياق (ويحميه في الـ RAM فوراً)
    SC_API void* __cdecl SC_File_Open(const wchar_t* path, uint8_t* key, int tokenSize, uint8_t* iv, uint64_t offset, uint64_t len);

    // Read: يقرأ ويفك التشفير مباشرة في ذاكرة VLC
    SC_API int __cdecl SC_File_Read(void* opaque, uint8_t* buf, unsigned int len);

    // Seek: يقفز لمكان معين في الفيديو
    SC_API int __cdecl SC_File_Seek(void* opaque, uint64_t offset);

    // Close: ينظف الذاكرة (يدمر المفاتيح ويفك حماية الـ RAM)
    SC_API void __cdecl SC_File_Close(void* opaque);


    // =============================================================
    // 4. تشفير الفهرس والميتاداتا (Header Crypto)
    // =============================================================

    SC_API void* __cdecl SC_HeaderCrypto_Init(uint8_t* keyToken, int tokenSize);
    SC_API bool __cdecl SC_HeaderCrypto_Process(void* ctxPtr, uint8_t* data, int length, uint8_t* iv, long long offset);
    SC_API void __cdecl SC_HeaderCrypto_Close(void* opaque);


    // ========================================================= 
    // 5. إعداد خصائص العلامة المائية   
    // ========================================================= 

    SC_API void __cdecl SC_Apply_Watermark(void* opaque, uint8_t* frameBuffer, int stride);
    SC_API void __cdecl SC_Set_Watermark_Config(void* opaque, int vidW, int vidH, int wmW, int wmH, uint8_t* pixelData, int mode);


    // =========================================================
    // 6. منطقة الـ PDF (دمج فك التشفير مع الرسم السريع)
    // =========================================================

    SC_API bool __cdecl SC_RenderPDFPage_Secure(
        void* fileCtx,            // سياق الملف المفتوح (يحتوي مفتاح فك التشفير)
        int pageIndex,            // رقم الصفحة
        int width, int height,    // الأبعاد المطلوبة (حسب زووم الشاشة)
        void* outBuffer,          // الذاكرة التي سنكتب فيها الصورة (تأتي من C# WPF)
        const wchar_t* watermark  // نص العلامة المائية ليتم حرقه
    );
    SC_API int __cdecl SC_GetPageCount(void* fileCtx, unsigned long fileLength);
    SC_API bool __cdecl SC_GetPageSize(void* fileCtx, unsigned long fileLength, int pageIndex, double* width, double* height);

    SC_API void __cdecl SC_PDF_Init();
    SC_API void __cdecl SC_PDF_Shutdown();


    // -----------------------------------------------------------------------------
    // 🔥🔥🔥 7. قسم محرك الحماية الشاملة الموضعية (SecureCore Protection API) 🔥🔥🔥
    // -----------------------------------------------------------------------------
    // 1. تفعيل الشاشة السوداء (تُستدعى عند فتح فيديو أو PDF للحماية من التصوير)
    SC_API int __cdecl SC_Security_ProtectWindow(HWND hwnd);

    // 2. إيقاف حماية النافذة (تُستدعى عند إغلاق الفيديو/المستند)
    SC_API int __cdecl SC_Security_UnprotectWindow();

    // 3. الإغلاق الشامل والعميق (يطفئ خيوط الحماية والتشفير وقاعدة البيانات معاً)
    SC_API void __cdecl SC_Full_Shutdown();

}

#endif // SECURE_CORE_API_H