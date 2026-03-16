#pragma once

#include <cstdint>
#include <cstddef>

namespace SecureCore {
    

        enum WatermarkMode {
            WM_MODE_FIXED,
            WM_MODE_RANDOM,
            WM_MODE_BOUNCING
        };

        struct WatermarkConfig {
            WatermarkMode mode;
            int x, y;
            int width, height;
            int speedX, speedY;
            uint8_t* pixelData;   // RGBA
            size_t pixelDataLen;
        };

        class WatermarkEngine {
        private:
            WatermarkConfig config;
            int frameW;
            int frameH;
            int _randomCounter;

        public:
            WatermarkEngine();

            void Init(int videoWidth, int videoHeight, WatermarkConfig cfg);
            void UpdatePosition();
            void BurnWatermark(uint8_t* frameBuffer, int stride);
        };

    
}