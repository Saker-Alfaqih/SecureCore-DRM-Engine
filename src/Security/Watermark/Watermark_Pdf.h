#pragma once
#include <windows.h>
#include <gdiplus.h>
#include <string>
#include <math.h> // نحتاجه للعمليات الحسابية لتغيير الألوان


#pragma comment(lib, "gdiplus.lib")
using namespace Gdiplus;

// متغيرات عامة لتهيئة GDI+
static ULONG_PTR gdiplusToken = 0;
static bool isGdiInitialized = false;

// دالة تهيئة مكتبة الرسم
void InitGDI() {
    if (!isGdiInitialized) {
        GdiplusStartupInput gdiplusStartupInput;
        GdiplusStartup(&gdiplusToken, &gdiplusStartupInput, NULL);
        isGdiInitialized = true;
    }
}


// إغلاق GDI+ (الدالة الجديدة المطلوبة)

void DestroyGDI() {
    // نتأكد أن المكتبة تعمل أصلاً ولدينا Token صالح
    if (gdiplusToken != 0) {
        // إغلاق الجلسة باستخدام الرقم
        Gdiplus::GdiplusShutdown(gdiplusToken);

        // تصفير المتغير لضمان عدم استخدامه بالخطأ مرة أخرى
        gdiplusToken = 0;
    }
}

// دالة الحرق (The Burner)
void BurnWatermarkOnPixels(void* buffer, int width, int height, int stride, const wchar_t* watermarkText) {
    if (!buffer || !watermarkText) return;

    // 1. التعامل مع الذاكرة كصورة (Bitmap)
    Bitmap bitmap(width, height, stride, PixelFormat32bppARGB, (BYTE*)buffer);
    Graphics graphics(&bitmap);

    // 2. إعدادات الجودة العالية
    graphics.SetSmoothingMode(SmoothingModeAntiAlias);
    graphics.SetTextRenderingHint(TextRenderingHintAntiAlias);

    // 3. الخط واللون (أحمر شفاف)
    FontFamily fontFamily(L"Arial");
    REAL emSize = (REAL)height * 0.04f; // حجم الخط 4% من الارتفاع
    Font font(&fontFamily, emSize, FontStyleBold, UnitPixel);
    SolidBrush brush(Color(60, 255, 0, 0)); // Alpha=60

    // 4. التدوير والموقع
    Matrix matrix;
    matrix.RotateAt(-45, PointF((REAL)width / 2, (REAL)height / 2));
    graphics.SetTransform(&matrix);

    // 5. توسيط النص
    RectF boundRect;
    graphics.MeasureString(watermarkText, -1, &font, PointF(0, 0), &boundRect);

    // 6. الرسم النهائي (تعديل البكسلات)
    graphics.DrawString(watermarkText, -1, &font,
        PointF(((REAL)width - boundRect.Width) / 2, ((REAL)height - boundRect.Height) / 2),
        &brush);

    graphics.Flush();
}
