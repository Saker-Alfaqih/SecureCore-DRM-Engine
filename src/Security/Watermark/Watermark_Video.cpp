#include "Watermark_Video.h"

#include <cstdlib>
#include <ctime>
#include <algorithm>
#include <cstring>

namespace SecureCore {

        WatermarkEngine::WatermarkEngine() {
            srand((unsigned int)time(0));
            memset(&config, 0, sizeof(WatermarkConfig));
            frameW = 0;
            frameH = 0;
            _randomCounter = 0;
        }

        void WatermarkEngine::Init(int videoWidth, int videoHeight, WatermarkConfig cfg) {
            frameW = videoWidth;
            frameH = videoHeight;
            config = cfg;

            if (config.speedX == 0) config.speedX = 2;
            if (config.speedY == 0) config.speedY = 2;

            if (config.mode == WM_MODE_RANDOM || config.mode == WM_MODE_BOUNCING) {
                int safeMaxX = (std::max)(1, frameW - config.width);
                int safeMaxY = (std::max)(1, frameH - config.height);

                config.x = rand() % safeMaxX;
                config.y = rand() % safeMaxY;
            }
        }

        void WatermarkEngine::UpdatePosition() {
            if (config.mode == WM_MODE_FIXED) return;

            if (config.mode == WM_MODE_BOUNCING) {
                config.x += config.speedX;
                config.y += config.speedY;

                if (config.x <= 0) {
                    config.x = 0;
                    config.speedX = -config.speedX;
                }
                else if (config.x + config.width >= frameW) {
                    config.x = frameW - config.width;
                    config.speedX = -config.speedX;
                }

                if (config.y <= 0) {
                    config.y = 0;
                    config.speedY = -config.speedY;
                }
                else if (config.y + config.height >= frameH) {
                    config.y = frameH - config.height;
                    config.speedY = -config.speedY;
                }
            }
            else if (config.mode == WM_MODE_RANDOM) {
                if (++_randomCounter > 60) {
                    int safeMaxX = (std::max)(1, frameW - config.width);
                    int safeMaxY = (std::max)(1, frameH - config.height);

                    config.x = rand() % safeMaxX;
                    config.y = rand() % safeMaxY;
                    _randomCounter = 0;
                }
            }
        }

        void WatermarkEngine::BurnWatermark(uint8_t* frameBuffer, int stride) {
            if (!config.pixelData || frameW == 0 || frameH == 0) return;

            UpdatePosition();

            int startX = (std::max)(0, config.x);
            int startY = (std::max)(0, config.y);
            int endX = (std::min)(frameW, config.x + config.width);
            int endY = (std::min)(frameH, config.y + config.height);

            for (int y = startY; y < endY; y++) {

                uint8_t* rowPtr = frameBuffer + (y * stride);
                uint8_t* wmRowStart = config.pixelData + ((y - config.y) * config.width * 4);

                for (int x = startX; x < endX; x++) {

                    int videoPixelIndex = x * 4;
                    int wmPixelIndex = (x - config.x) * 4;

                    uint8_t alpha = wmRowStart[wmPixelIndex + 3];

                    if (alpha > 0) {
                        float a = alpha / 255.0f;
                        float invA = 1.0f - a;

                        // Blue
                        rowPtr[videoPixelIndex] =
                            (uint8_t)((wmRowStart[wmPixelIndex + 2] * a) +
                                (rowPtr[videoPixelIndex] * invA));

                        // Green
                        rowPtr[videoPixelIndex + 1] =
                            (uint8_t)((wmRowStart[wmPixelIndex + 1] * a) +
                                (rowPtr[videoPixelIndex + 1] * invA));

                        // Red
                        rowPtr[videoPixelIndex + 2] =
                            (uint8_t)((wmRowStart[wmPixelIndex] * a) +
                                (rowPtr[videoPixelIndex + 2] * invA));
                    }
                }
            }
        }

    
}