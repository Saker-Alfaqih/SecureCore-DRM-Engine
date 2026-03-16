# -----------------------------------------------------------------------------
# تكوين المشروع الأساسي
# -----------------------------------------------------------------------------
cmake_minimum_required (VERSION 3.15)
project ("SecureCore" VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# مخرجات البناء
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

# ==============================================================================
# 🛡️ إعدادات الحماية والأمان لمترجم مايكروسوفت (MSVC) - (مستوردة من مكتبة الحماية)
# ==============================================================================
if(MSVC)
    add_compile_options(/W4 /permissive-) # تحذيرات عالية، التزام بالمعايير
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS) # لمنع أخطاء الدوال القديمة
    #add_compile_definitions(NOMINMAX) # منع تداخل الماكرو min/max

    # 1. إزالة خيار الاستثناءات العادي لتجنب التعارض
    foreach(flag_var
            CMAKE_CXX_FLAGS 
            CMAKE_CXX_FLAGS_DEBUG 
            CMAKE_CXX_FLAGS_RELEASE)
        if(${flag_var} MATCHES "/EHsc")
            string(REPLACE "/EHsc" "" ${flag_var} "${${flag_var}}")
        endif()
    endforeach()
endif()

# البحث عن المكتبات المثبتة عبر vcpkg
find_package(OpenSSL REQUIRED)
find_package(jsoncpp CONFIG REQUIRED)
find_package(sqlcipher CONFIG REQUIRED)



# ==========================================
# 1. جمع الملفات وإنشاء الهدف أولاً (الترتيب مهم)
# ==========================================
file(GLOB_RECURSE SOURCES "src/*.cpp" "src/*.h")

add_library(SecureCore SHARED ${SOURCES})


# ==========================================
# 2. إعدادات الهدف (بعد أن تم إنشاؤه بنجاح)
# ==========================================

# 🛡️ تفعيل الاستثناءات الهيكلية (SEH) لالتقاط أخطاء الذاكرة ومنع انهيار C# (مهم جداً للحماية)
if(MSVC)
    target_compile_options(SecureCore PRIVATE /EHa)
endif()

# تضمين الملفات
target_include_directories(SecureCore PUBLIC
    "${PROJECT_SOURCE_DIR}/include"
    "${PROJECT_SOURCE_DIR}/src"
)

# تعريف لتصدير الدوال
target_compile_definitions(SecureCore PRIVATE SECURE_CORE_EXPORTS SECURECORE_EXPORTS)

# ربط كل المكتبات
target_link_libraries(SecureCore PRIVATE 
    OpenSSL::SSL 
    OpenSSL::Crypto
    JsonCpp::JsonCpp
    sqlcipher::sqlcipher
    tbs.lib 
    WbemUuid.lib
    # --- مكتبات نظام ويندوز (الخاصة بمحرك الحماية) ---
    kernel32
    user32
    gdi32
    dwmapi      # لـ Screen Affinity
    d3d11       # لـ Secure Renderer
    dxgi        # لـ GPU Monitoring
    psapi       # لـ Process Enumeration
    bcrypt      # لـ Random Generation
    crypt32     # لـ Hashing
    wintrust    # لـ Signature Verification
    shlwapi     # لـ Path Manipulation
    pdh         # لـ Performance Counters
    imagehlp    # لـ IAT Parsing
)

# ==========================================
# إعداد وربط مكتبة PDFium اليدوية
# ==========================================
set(PDFIUM_DIR "${PROJECT_SOURCE_DIR}/external/pdfium")

# 1. إخبار المشروع بمكان ملفات الهيدر (Include)
target_include_directories(SecureCore PRIVATE "${PDFIUM_DIR}/include")

# 2. ربط ملف الـ lib الخاص بـ PDFium
target_link_libraries(SecureCore PRIVATE "${PDFIUM_DIR}/lib/pdfium.dll.lib")

# 3. خطوة سحرية: نسخ ملف الـ DLL تلقائياً إلى مجلد المخرجات (bin) عند كل عملية بناء
# لكي يعمل البرنامج بدون مشكلة "pdfium.dll was not found"
add_custom_command(TARGET SecureCore POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "${PDFIUM_DIR}/bin/pdfium.dll"
    $<TARGET_FILE_DIR:SecureCore>
)


message(STATUS "Build setup complete. Output: ${CMAKE_BINARY_DIR}/bin")
