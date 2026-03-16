#include "CryptoWrapper.h"
#include <openssl/sha.h>
#include <openssl/aes.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <stdexcept>
#include <memory>

namespace SecureCore {
 

     
        // ---------------------------------------------------------
        // (باقي الدوال كما هي من الدفعة السابقة: SHA, AES, Utils)
        // سأعيد كتابة AES للتأكد من تكاملها هنا
        // ---------------------------------------------------------

        std::string CryptoWrapper::ComputeSHA256(const std::string& data) {
            unsigned char hash[SHA256_DIGEST_LENGTH];
            SHA256_CTX sha256;
            SHA256_Init(&sha256);
            SHA256_Update(&sha256, data.c_str(), data.size());
            SHA256_Final(hash, &sha256);
            std::stringstream ss;
            for (int i = 0; i < SHA256_DIGEST_LENGTH; i++)
                ss << std::hex << std::setw(2) << std::setfill('0') << (int)hash[i];
            return ss.str();
        }

        std::string CryptoWrapper::ComputeFileSHA256(const std::string& filePath) {
            std::ifstream file(filePath, std::ios::binary);
            if (!file.is_open()) throw std::runtime_error("Cannot open file for hashing");
            SHA256_CTX sha256;
            SHA256_Init(&sha256);
            char buffer[4096];
            while (file.read(buffer, sizeof(buffer))) SHA256_Update(&sha256, buffer, file.gcount());
            if (file.gcount() > 0) SHA256_Update(&sha256, buffer, file.gcount());
            unsigned char hash[SHA256_DIGEST_LENGTH];
            SHA256_Final(hash, &sha256);
            std::stringstream ss;
            for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) ss << std::hex << std::setw(2) << std::setfill('0') << (int)hash[i];
            return ss.str();
        }
        
        std::vector<unsigned char> CryptoWrapper::AES_Encrypt(const std::vector<unsigned char>& data, const std::vector<unsigned char>& key, const std::vector<unsigned char>& iv) {
            EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
            if (!ctx) throw std::runtime_error("Cipher context failed");
            std::vector<unsigned char> cipherText(data.size() + AES_BLOCK_SIZE);
            int len = 0, cipherTextLen = 0;
            if (1 != EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key.data(), iv.data())) throw std::runtime_error("EncryptInit failed");
            if (1 != EVP_EncryptUpdate(ctx, cipherText.data(), &len, data.data(), data.size())) throw std::runtime_error("EncryptUpdate failed");
            cipherTextLen = len;
            if (1 != EVP_EncryptFinal_ex(ctx, cipherText.data() + len, &len)) throw std::runtime_error("EncryptFinal failed");
            cipherTextLen += len;
            EVP_CIPHER_CTX_free(ctx);
            cipherText.resize(cipherTextLen);
            return cipherText;
        }

        std::vector<unsigned char> CryptoWrapper::AES_Decrypt(const std::vector<unsigned char>& encryptedData, const std::vector<unsigned char>& key, const std::vector<unsigned char>& iv) {
            EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
            if (!ctx) throw std::runtime_error("Cipher context failed");
            std::vector<unsigned char> plainText(encryptedData.size());
            int len = 0, plainTextLen = 0;
            if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key.data(), iv.data())) throw std::runtime_error("DecryptInit failed");
            if (1 != EVP_DecryptUpdate(ctx, plainText.data(), &len, encryptedData.data(), encryptedData.size())) throw std::runtime_error("DecryptUpdate failed");
            plainTextLen = len;
            if (1 != EVP_DecryptFinal_ex(ctx, plainText.data() + len, &len)) throw std::runtime_error("DecryptFinal failed");
            plainTextLen += len;
            EVP_CIPHER_CTX_free(ctx);
            plainText.resize(plainTextLen);
            return plainText;
        }

        std::vector<unsigned char> CryptoWrapper::GenerateRandomBytes(int size) {
            std::vector<unsigned char> buf(size);
            if (RAND_bytes(buf.data(), size) != 1) throw std::runtime_error("Random gen failed");
            return buf;
        }

        std::string CryptoWrapper::BytesToHex(const std::vector<unsigned char>& data) {
            std::stringstream ss; ss << std::hex << std::setfill('0');
            for (unsigned char b : data) ss << std::setw(2) << (int)b;
            return ss.str();
        }

        std::vector<unsigned char> CryptoWrapper::HexToBytes(const std::string& hex) {
            std::vector<unsigned char> bytes;
            for (unsigned int i = 0; i < hex.length(); i += 2) {
                std::string byteString = hex.substr(i, 2);
                bytes.push_back((unsigned char)strtol(byteString.c_str(), NULL, 16));
            }
            return bytes;
        }

    
}
