#ifndef TRACKER_DB_H
#define TRACKER_DB_H

#include <string>
#include <unordered_map>

namespace NetShadow {

// ============================================================================
// DomainCategory — privacy/purpose classification for a network domain
// ============================================================================
enum class DomainCategory {
    PRODUCTIVE,      // Legitimate, user-intended traffic (work tools, news, etc.)
    ADVERTISING,     // Ad networks and display-advertising infrastructure
    ANALYTICS,       // User-behaviour analytics and A/B testing services
    TELEMETRY,       // OS / app telemetry and crash-reporting endpoints
    SOCIAL_TRACKER,  // Social-media pixel trackers (Facebook, Twitter buttons, etc.)
    CDN,             // Content-delivery networks (usually benign but worth noting)
    SUSPICIOUS,      // Score-overridden: high combined suspicion
    UNKNOWN          // Not found in any tracker list
};

// Human-readable name for a category
std::string categoryToString(DomainCategory cat);

// Hex colour string for HTML/CSS rendering of each category
std::string categoryToColor(DomainCategory cat);

// ============================================================================
// DomainInfo — everything we know about a domain from the tracker lists
// ============================================================================
struct DomainInfo {
    std::string    domain;                         // Domain (as looked up)
    DomainCategory category = DomainCategory::UNKNOWN;
    std::string    company;                        // Owning company name
    std::string    description;                    // Human-readable explanation
};

// ============================================================================
// TrackerDB
//
// Loads two domain lists at startup:
//   1. disconnect.json  — Disconnect.me tracker protection list (JSON)
//   2. easylist.txt     — EasyList ad-blocking plain-text list
//
// Lookup strategy (fastest first):
//   a. Exact match:             "cdn.doubleclick.net"
//   b. Iterative parent strip:  "cdn.evil.com" → "evil.com"
//
// All lookups are O(1) amortised (unordered_map + at most ~4 parent checks).
// Thread-safe for reads after load() returns (map is never mutated afterwards).
// ============================================================================
class TrackerDB {
public:
    TrackerDB() = default;

    // Load both tracker lists.  Gracefully skips any file that can't be opened.
    // Returns total number of unique domains loaded.
    size_t load(const std::string& disconnect_json_path,
                const std::string& easylist_txt_path);

    // Look up a domain (or SNI string).
    // Returns UNKNOWN if the domain (and no parent domain) is in any list.
    DomainInfo lookup(const std::string& sni) const;

    // Total unique domains stored
    size_t size() const { return db_.size(); }

    // True after load() has been called (even if both files were missing)
    bool isLoaded() const { return loaded_; }

private:
    std::unordered_map<std::string, DomainInfo> db_;
    bool loaded_ = false;

    // --- File-format specific loaders ---
    size_t loadDisconnect(const std::string& path);
    size_t loadEasyList(const std::string& path);

    // Insert without overwriting higher-quality entries
    void insertDomain(const std::string& domain,
                      DomainCategory     category,
                      const std::string& company,
                      const std::string& description);

    // Strip the leftmost label: "cdn.evil.com" → "evil.com"
    static std::string stripSubdomain(const std::string& domain);
};

} // namespace NetShadow

#endif // TRACKER_DB_H
