#pragma once

#include <string>
#include <vector>

namespace SecureCore {

      

        class CryptoWrapper {
        public:
            
            // =========================================================
            // 2. دوال الهاش (Hashing)
            // =========================================================
            static std::string ComputeSHA256(const std::string& data);
            static std::string ComputeFileSHA256(const std::string& filePath);

            // =========================================================
            // 3. دوال التشفير المتناظر (AES-256-CBC)
            // =========================================================
            static std::vector<unsigned char> AES_Encrypt(
                const std::vector<unsigned char>& data,
                const std::vector<unsigned char>& key,
                const std::vector<unsigned char>& iv
            );

            static std::vector<unsigned char> AES_Decrypt(
                const std::vector<unsigned char>& encryptedData,
                const std::vector<unsigned char>& key,
                const std::vector<unsigned char>& iv
            );

            // =========================================================
            // 4. أدوات مساعدة
            // =========================================================
            static std::vector<unsigned char> GenerateRandomBytes(int size);
            static std::string BytesToHex(const std::vector<unsigned char>& data);
            static std::vector<unsigned char> HexToBytes(const std::string& hex);
        };
    
}

