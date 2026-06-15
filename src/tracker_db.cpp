#include "tracker_db.h"
#include <fstream>
#include <iostream>
#include <sstream>
#include <algorithm>
#include <cctype>

// nlohmann/json — pulled in via CMake FetchContent
#include <nlohmann/json.hpp>
using json = nlohmann::json;

namespace NetShadow {

// ============================================================================
// Category helpers
// ============================================================================

std::string categoryToString(DomainCategory cat) {
    switch (cat) {
        case DomainCategory::PRODUCTIVE:     return "Productive";
        case DomainCategory::ADVERTISING:    return "Advertising";
        case DomainCategory::ANALYTICS:      return "Analytics";
        case DomainCategory::TELEMETRY:      return "Telemetry";
        case DomainCategory::SOCIAL_TRACKER: return "Social Tracker";
        case DomainCategory::CDN:            return "CDN";
        case DomainCategory::SUSPICIOUS:     return "Suspicious";
        case DomainCategory::UNKNOWN:
        default:                             return "Unknown";
    }
}

std::string categoryToColor(DomainCategory cat) {
    switch (cat) {
        case DomainCategory::PRODUCTIVE:     return "#22c55e"; // green
        case DomainCategory::ADVERTISING:    return "#f97316"; // orange
        case DomainCategory::ANALYTICS:      return "#eab308"; // amber
        case DomainCategory::TELEMETRY:      return "#a855f7"; // purple
        case DomainCategory::SOCIAL_TRACKER: return "#3b82f6"; // blue
        case DomainCategory::CDN:            return "#06b6d4"; // cyan
        case DomainCategory::SUSPICIOUS:     return "#ef4444"; // red
        case DomainCategory::UNKNOWN:
        default:                             return "#6b7280"; // gray
    }
}

// ============================================================================
// TrackerDB::load — top-level entry point
// ============================================================================

size_t TrackerDB::load(const std::string& disconnect_json_path,
                       const std::string& easylist_txt_path) {
    size_t total = 0;
    total += loadDisconnect(disconnect_json_path);
    total += loadEasyList(easylist_txt_path);
    loaded_ = true;
    return total;
}

// ============================================================================
// Disconnect.me JSON format:
//
//  {
//    "categories": {
//      "Advertising": [
//        { "Company Name": { "domain.com": ["domain.com", "sub.domain.com"] } },
//        ...
//      ],
//      "Analytics": [...],
//      "Social":    [...],
//      "Disconnect": [...],   // Disconnect's own telemetry blocklist
//      "Content":   [...]     // CDN / content providers
//    }
//  }
// ============================================================================
size_t TrackerDB::loadDisconnect(const std::string& path) {
    std::ifstream f(path);
    if (!f.is_open()) {
        std::cerr << "  [TrackerDB] Warning: Cannot open '" << path
                  << "' — Disconnect.me list not loaded.\n";
        return 0;
    }

    json j;
    try {
        f >> j;
    } catch (const json::exception& e) {
        std::cerr << "  [TrackerDB] Warning: JSON parse error in '" << path
                  << "': " << e.what() << "\n";
        return 0;
    }

    if (!j.contains("categories")) {
        std::cerr << "  [TrackerDB] Warning: 'categories' key missing in '"
                  << path << "'.\n";
        return 0;
    }

    // Map Disconnect.me category names to our enum
    auto mapCat = [](const std::string& name) -> DomainCategory {
        if (name == "Advertising")  return DomainCategory::ADVERTISING;
        if (name == "Analytics")    return DomainCategory::ANALYTICS;
        if (name == "Social")       return DomainCategory::SOCIAL_TRACKER;
        if (name == "Disconnect")   return DomainCategory::TELEMETRY;
        if (name == "Content")      return DomainCategory::CDN;
        return DomainCategory::UNKNOWN;
    };

    size_t count = 0;

    for (auto& [cat_name, companies_array] : j["categories"].items()) {
        DomainCategory cat = mapCat(cat_name);

        // companies_array is a JSON array of objects
        for (auto& company_entry : companies_array) {
            // Each company_entry: { "CompanyName": { "domain": [...urls...] } }
            for (auto& [company_name, domain_map] : company_entry.items()) {
                for (auto& [main_domain, urls_value] : domain_map.items()) {
                    // Normalise to lowercase
                    std::string dom = main_domain;
                    std::transform(dom.begin(), dom.end(), dom.begin(), ::tolower);

                    std::string desc = company_name + " (" + cat_name + " tracker)";
                    insertDomain(dom, cat, company_name, desc);
                    ++count;

                    // Also register every specific URL listed under this domain
                    if (urls_value.is_array()) {
                        for (auto& url_val : urls_value) {
                            if (!url_val.is_string()) continue;
                            std::string url = url_val.get<std::string>();

                            // Strip protocol (https://, http://)
                            auto proto_pos = url.find("://");
                            if (proto_pos != std::string::npos)
                                url = url.substr(proto_pos + 3);

                            // Strip path (everything after the first '/')
                            auto slash_pos = url.find('/');
                            if (slash_pos != std::string::npos)
                                url = url.substr(0, slash_pos);

                            std::transform(url.begin(), url.end(), url.begin(), ::tolower);

                            if (!url.empty() && url != dom &&
                                url.find('.') != std::string::npos) {
                                insertDomain(url, cat, company_name, desc);
                                ++count;
                            }
                        }
                    }
                }
            }
        }
    }

    return count;
}

// ============================================================================
// EasyList plain-text format:
//   Lines starting with "||" are domain-blocking rules: ||ads.example.com^
//   Lines starting with "!"  are comments (skip).
//   Lines starting with "@@" are exceptions/whitelists (skip).
// ============================================================================
size_t TrackerDB::loadEasyList(const std::string& path) {
    std::ifstream f(path);
    if (!f.is_open()) {
        std::cerr << "  [TrackerDB] Warning: Cannot open '" << path
                  << "' — EasyList not loaded.\n";
        return 0;
    }

    size_t count = 0;
    std::string line;

    while (std::getline(f, line)) {
        // Skip blank lines, comments, section headers, whitelist entries
        if (line.empty() || line[0] == '!' || line[0] == '[') continue;
        if (line.size() >= 2 && line[0] == '@' && line[1] == '@') continue;

        // Only process domain-blocking rules: ||domain.com^
        if (line.size() < 4 || line[0] != '|' || line[1] != '|') continue;

        std::string domain = line.substr(2); // strip leading "||"

        // Strip trailing options after '^'
        auto caret = domain.find('^');
        if (caret != std::string::npos)
            domain = domain.substr(0, caret);

        // Validity checks: must look like a domain
        if (domain.find('.') == std::string::npos) continue;  // no dot
        if (domain.find('/') != std::string::npos) continue;  // has path
        if (domain.find('*') != std::string::npos) continue;  // wildcard (skip complex)
        if (domain.find(' ') != std::string::npos) continue;  // has spaces

        std::transform(domain.begin(), domain.end(), domain.begin(), ::tolower);

        // EasyList is primarily advertising; no company info available
        insertDomain(domain, DomainCategory::ADVERTISING, "", "EasyList ad/tracking domain");
        ++count;
    }

    return count;
}

// ============================================================================
// Insert a domain entry — higher-quality entries (with company info) win
// ============================================================================
void TrackerDB::insertDomain(const std::string& domain,
                              DomainCategory     category,
                              const std::string& company,
                              const std::string& description) {
    auto it = db_.find(domain);
    if (it == db_.end()) {
        // New entry
        db_[domain] = { domain, category, company, description };
    } else {
        // Entry exists — only upgrade if we have richer info (company name)
        if (!company.empty() && it->second.company.empty()) {
            it->second.company     = company;
            it->second.description = description;
            it->second.category    = category; // More specific source wins
        }
    }
}

// ============================================================================
// TrackerDB::lookup — O(1) exact + iterative parent-strip fallback
// ============================================================================
DomainInfo TrackerDB::lookup(const std::string& sni) const {
    if (sni.empty()) {
        return { sni, DomainCategory::UNKNOWN, "", "No SNI (raw IP connection)" };
    }

    // Normalise to lowercase
    std::string domain = sni;
    std::transform(domain.begin(), domain.end(), domain.begin(), ::tolower);

    // 1. Exact match
    auto it = db_.find(domain);
    if (it != db_.end()) {
        return it->second;
    }

    // 2. Iteratively strip left-most label: cdn.evil.com → evil.com → com
    std::string candidate = domain;
    while (true) {
        candidate = stripSubdomain(candidate);
        // Stop when no dot remains (bare TLD like "com" — not useful)
        if (candidate.empty() || candidate.find('.') == std::string::npos) break;

        it = db_.find(candidate);
        if (it != db_.end()) {
            // Return a copy with the original full SNI as the domain field
            DomainInfo info   = it->second;
            info.domain       = domain;  // keep the real SNI, not the match key
            return info;
        }
    }

    // Not in any list
    return { domain, DomainCategory::UNKNOWN, "", "Not found in tracker lists" };
}

std::string TrackerDB::stripSubdomain(const std::string& domain) {
    auto dot = domain.find('.');
    if (dot == std::string::npos) return "";
    return domain.substr(dot + 1);
}

} // namespace NetShadow
