#include "ThreatClassifier.h"
#include "../../Common/SecureCoreConfig.h"
#include <algorithm>
#include <sstream>
#include <iostream>
#include <mutex>

namespace SecureCore {

    ThreatClassifier::ThreatClassifier() {
        // Initialize classification counts
        m_classificationCounts[ThreatLevel::Low] = 0;
        m_classificationCounts[ThreatLevel::Medium] = 0;
        m_classificationCounts[ThreatLevel::High] = 0;
        m_classificationCounts[ThreatLevel::Critical] = 0;
    }

    ThreatLevel ThreatClassifier::ClassifyThreat(const ThreatEvent& event) {
        std::lock_guard<std::mutex> lock(m_mutex);

        // Check custom rules first
        for (const auto& rule : m_customRules) {
            if (rule.category == event.category) {
                std::string descStr(event.description);
                if (MatchesPattern(descStr, rule.pattern)) {
                 

                    m_classificationCounts[rule.level]++;
                    return rule.level;
                }
            }
        }

        // Calculate threat score
        uint8_t score = CalculateThreatScore(event);

        // Map score to threat level
        ThreatLevel level;
        if (score >= 80) {
            level = ThreatLevel::Critical;
        }
        else if (score >= 60) {
            level = ThreatLevel::High;
        }
        else if (score >= 40) {
            level = ThreatLevel::Medium;
        }
        else {
            level = ThreatLevel::Low;
        }

      

        m_classificationCounts[level]++;
        return level;
    }

    uint8_t ThreatClassifier::CalculateThreatScore(const ThreatEvent& event) {
        // Get base score from category
        uint8_t baseScore = GetBaseScore(event.category);

        // Apply modifiers
        uint8_t finalScore = ApplyScoreModifiers(baseScore, event);

        // Ensure score is in valid range  
        return (std::min)(finalScore, static_cast<uint8_t>(100));
    }

    ThreatResponse ThreatClassifier::GetRecommendedResponse(ThreatLevel level) {
        auto& config = ConfigManager::GetInstance();
        return config.GetThreatResponse(level);
    }

    void ThreatClassifier::AddThreatRule(ThreatCategory category,
        const std::string& descriptionPattern,
        ThreatLevel level) {
        std::lock_guard<std::mutex> lock(m_mutex);

        ThreatRule rule;
        rule.category = category;
        rule.pattern = descriptionPattern;
        rule.level = level;

        m_customRules.push_back(rule);

      
    }

    void ThreatClassifier::ClearThreatRules() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_customRules.clear();
        
    }

    std::string ThreatClassifier::GetStatistics() const {
        std::lock_guard<std::mutex> lock(m_mutex);

        std::ostringstream oss;

        // نستخدم static_cast<unsigned long long> لضمان أن المترجم يفهم الرقم
        // ونستخدم \" بدلاً من &quot; ليكون JSON صحيحاً
        oss << "{"
            << "\"classifications\":{"

            // التحويل القسري (Casting) يحل مشكلة الـ Operator <<
            << "\"low\":" << static_cast<unsigned long long>(m_classificationCounts.at(ThreatLevel::Low)) << ","
            << "\"medium\":" << static_cast<unsigned long long>(m_classificationCounts.at(ThreatLevel::Medium)) << ","
            << "\"high\":" << static_cast<unsigned long long>(m_classificationCounts.at(ThreatLevel::High)) << ","
            << "\"critical\":" << static_cast<unsigned long long>(m_classificationCounts.at(ThreatLevel::Critical))

            << "},"
            << "\"customRules\":" << static_cast<size_t>(m_customRules.size())
            << "}";

        return oss.str();
    }


    bool ThreatClassifier::MatchesPattern(const std::string& description,
        const std::string& pattern) const {
        // Simple substring match (case-insensitive)
        std::string lowerDesc = description;
        std::string lowerPattern = pattern;

        std::transform(lowerDesc.begin(), lowerDesc.end(),
            lowerDesc.begin(), ::tolower);
        std::transform(lowerPattern.begin(), lowerPattern.end(),
            lowerPattern.begin(), ::tolower);

        return lowerDesc.find(lowerPattern) != std::string::npos;
    }

    uint8_t ThreatClassifier::GetBaseScore(ThreatCategory category) const {
        switch (category) {
        case ThreatCategory::Unknown:
            return 10;

        case ThreatCategory::ScreenRecording:
            return 50;

        case ThreatCategory::APIHooking:
            return 60;

        case ThreatCategory::DLLInjection:
            return 70;

        case ThreatCategory::Debugging:
            return 80;

        case ThreatCategory::GPUCapture:
            return 75;

        case ThreatCategory::MemoryTampering:
            return 85;

        case ThreatCategory::ProcessDuplication:
            return 65;

        default:
            return 20;
        }
    }



    uint8_t ThreatClassifier::ApplyScoreModifiers(uint8_t baseScore, const ThreatEvent& event) const {
        // نستخدم int هنا للحسابات المؤقتة لتجنب الـ Overflow
        int currentScore = static_cast<int>(baseScore);

        // Modifier 4: Check protection level context
        const auto& config = ConfigManager::GetInstance().GetConfig();
        if (config.level == ProtectionLevel::Hardened) {
            // Increase sensitivity in hardened mode
            currentScore += 10;
        }

        // Modifier 5: Check for known malicious patterns
        // 1. تحويل المصفوفة الثابتة إلى كائن std::string للبحث براحة
        std::string descStr(event.description);

        // 2. الآن يمكنك استخدام .find() كما كنت تفعل سابقاً
        if (descStr.find("injection") != std::string::npos) {
            currentScore += 15;
        }

        if (descStr.find("hook") != std::string::npos) {
            currentScore += 10;
        }

        if (descStr.find("unsigned") != std::string::npos) {
            currentScore += 20;
        }

        // في النهاية نطبق الحد الأقصى (100) ونحول النتيجة لـ uint8_t
        
        return static_cast<uint8_t>((std::min)(currentScore, 100));
    }

} // namespace SecureCore