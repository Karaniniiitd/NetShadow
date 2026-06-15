#ifndef PRIVACY_CLASSIFIER_H
#define PRIVACY_CLASSIFIER_H

#include "types.h"
#include "tracker_db.h"
#include "sleep_detector.h"
#include <string>
#include <ctime>
#include <chrono>

namespace NetShadow {

// ============================================================================
// PrivacyLabel — classification output for a single network flow
// ============================================================================
struct PrivacyLabel {
    DomainCategory category;              // Final category (may be upgraded to SUSPICIOUS)
    bool           is_background  = false;// Flow occurred while user was idle
    bool           is_large_upload = false;// bytes_out significantly > bytes_in
    bool           is_unusual_hour = false;// Connection started between 1am–5am local
    bool           is_unknown_ip   = false;// No TLS SNI — raw IP destination
    int            suspicion_score = 0;   // 0–100 composite score
    std::string    reason;                // Human-readable explanation of each flag
};

// ============================================================================
// PrivacyClassifier
//
// Assigns a PrivacyLabel to a (Connection + DomainInfo) pair.
//
// Scoring rules — additive, capped at 100:
//   +30  Known tracker: ADVERTISING / ANALYTICS / SOCIAL_TRACKER / TELEMETRY
//   +25  No SNI present (opaque raw-IP connection)
//   +20  Large upload: bytes_out > bytes_in (upload-heavy)
//   +15  Background: majority of flow overlapped with a user-idle window
//   +10  Unusual hour: flow started between 01:00–04:59 local time
//
// If the resulting score >= 70, the category is overridden to SUSPICIOUS.
//
// Requires SleepDetector by const-reference — reads idle periods only.
// Thread-safe (classify() has no mutable state).
// ============================================================================
class PrivacyClassifier {
public:
    explicit PrivacyClassifier(const SleepDetector& sleep_detector);

    // Classify a completed connection.
    PrivacyLabel classify(const DPI::Connection& conn,
                          const DomainInfo&       domain_info) const;

    // Utility: convert a steady_clock time point to Unix time_t.
    // Uses a reference snapshot taken at first call.
    static time_t steadyToUnix(std::chrono::steady_clock::time_point tp);

private:
    const SleepDetector& sleep_;

    // Get the local wall-clock hour (0–23) for a time_t
    static int localHour(time_t t);
};

} // namespace NetShadow

#endif // PRIVACY_CLASSIFIER_H
