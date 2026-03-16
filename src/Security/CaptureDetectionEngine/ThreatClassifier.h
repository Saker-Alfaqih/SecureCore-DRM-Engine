#pragma once

#include "../../Common/SecureCoreTypes.h"
#include <string>
#include <vector>
#include <unordered_map>
#include <mutex>

namespace SecureCore {

/**
 * @brief Threat classification and scoring engine
 * 
 * This module classifies threats based on multiple factors
 * and assigns appropriate risk levels.
 */
class ThreatClassifier {
public:
    ThreatClassifier();
    ~ThreatClassifier() = default;
    
    /**
     * @brief Classify a threat event
     * @param event Threat event to classify
     * @return Classified threat level
     */
    ThreatLevel ClassifyThreat(const ThreatEvent& event);
    
    /**
     * @brief Calculate threat score
     * @param event Threat event
     * @return Threat score (0-100)
     */
    uint8_t CalculateThreatScore(const ThreatEvent& event);
    
    /**
     * @brief Get recommended response for threat level
     * @param level Threat level
     * @return Recommended response action
     */
    ThreatResponse GetRecommendedResponse(ThreatLevel level);
    
    /**
     * @brief Add custom threat rule
     * @param category Threat category
     * @param descriptionPattern Pattern to match
     * @param level Threat level to assign
     */
    void AddThreatRule(ThreatCategory category, 
                      const std::string& descriptionPattern,
                      ThreatLevel level);
    
    /**
     * @brief Clear all custom threat rules
     */
    void ClearThreatRules();
    
    /**
     * @brief Get threat statistics
     * @return Statistics as string
     */
    std::string GetStatistics() const;
    
private:
    /**
     * @brief Check if description matches pattern
     * @param description Description to check
     * @param pattern Pattern to match
     * @return true if matches, false otherwise
     */
    bool MatchesPattern(const std::string& description, 
                       const std::string& pattern) const;
    
    /**
     * @brief Get base score for threat category
     * @param category Threat category
     * @return Base score (0-50)
     */
    uint8_t GetBaseScore(ThreatCategory category) const;
    
    /**
     * @brief Apply modifiers to threat score
     * @param baseScore Base score
     * @param event Threat event
     * @return Modified score
     */
    uint8_t ApplyScoreModifiers(uint8_t baseScore, const ThreatEvent& event) const;
    
private:
    // Custom threat rules
    struct ThreatRule {
        ThreatCategory category;
        std::string pattern;
        ThreatLevel level;
    };
    
    std::vector<ThreatRule> m_customRules;
    mutable std::mutex m_mutex;
    
    // Statistics
    std::unordered_map<ThreatLevel, uint64_t> m_classificationCounts;
};

} // namespace SecureCore