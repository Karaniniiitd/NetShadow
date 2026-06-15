#include "privacy_classifier.h"
#include <sstream>
#include <algorithm>
#include <chrono>
#include <ctime>
#include <mutex>

namespace NetShadow {

PrivacyClassifier::PrivacyClassifier(const SleepDetector& sleep_detector)
    : sleep_(sleep_detector)
{}

// ============================================================================
// classify — Main scoring function
// ============================================================================
PrivacyLabel PrivacyClassifier::classify(const DPI::Connection& conn,
                                          const DomainInfo&       domain_info) const {
    PrivacyLabel label;
    label.category = domain_info.category;

    int score = 0;
    std::ostringstream reason;

    // Derive wall-clock timestamps from steady_clock time points
    time_t flow_start = steadyToUnix(conn.first_seen);
    time_t flow_end   = steadyToUnix(conn.last_seen);

    // ------------------------------------------------------------------
    // Rule 1: Known tracker (+30)
    // ------------------------------------------------------------------
    bool is_tracker = (domain_info.category == DomainCategory::ADVERTISING  ||
                       domain_info.category == DomainCategory::ANALYTICS    ||
                       domain_info.category == DomainCategory::SOCIAL_TRACKER ||
                       domain_info.category == DomainCategory::TELEMETRY);
    if (is_tracker) {
        score += 30;
        reason << "Known " << categoryToString(domain_info.category) << " tracker";
        if (!domain_info.company.empty())
            reason << " (" << domain_info.company << ")";
        reason << "; ";
    }

    // ------------------------------------------------------------------
    // Rule 2: No SNI — raw IP connection (+25)
    // ------------------------------------------------------------------
    label.is_unknown_ip = conn.sni.empty();
    if (label.is_unknown_ip) {
        score += 25;
        reason << "No TLS SNI — opaque raw-IP connection; ";
    }

    // ------------------------------------------------------------------
    // Rule 3: Upload-heavy — bytes_out > bytes_in (+20)
    //         Purely outbound (no reply) — slightly less suspicious (+15)
    // ------------------------------------------------------------------
    if (conn.bytes_out > conn.bytes_in) {
        label.is_large_upload = true;
        if (conn.bytes_in > 0) {
            score += 20;
            reason << "Upload-heavy ("
                   << (conn.bytes_out / 1024) << " KB ↑ vs "
                   << (conn.bytes_in  / 1024) << " KB ↓); ";
        } else {
            // bytes_in == 0: one-way exfiltration candidate
            score += 15;
            reason << "Outbound-only (no server reply received); ";
        }
    }

    // ------------------------------------------------------------------
    // Rule 4: Background — flow during user idle period (+15)
    // ------------------------------------------------------------------
    if (sleep_.wasIdleDuring(flow_start, flow_end)) {
        label.is_background = true;
        score += 15;
        reason << "Active while user was idle (background activity); ";
    }

    // ------------------------------------------------------------------
    // Rule 5: Unusual hour — 01:00–04:59 local time (+10)
    // ------------------------------------------------------------------
    int hour = localHour(flow_start);
    label.is_unusual_hour = (hour >= 1 && hour < 5);
    if (label.is_unusual_hour) {
        score += 10;
        // Format hour as "02:xx"
        char buf[8];
        snprintf(buf, sizeof(buf), "%02d:xx", hour);
        reason << "Unusual hour (" << buf << " local time); ";
    }

    // ------------------------------------------------------------------
    // Cap and assign
    // ------------------------------------------------------------------
    label.suspicion_score = std::min(score, 100);

    // High-score override
    if (label.suspicion_score >= 70) {
        label.category = DomainCategory::SUSPICIOUS;
        reason << "[Score " << label.suspicion_score << " ≥ 70 → Suspicious]";
    }

    label.reason = reason.str();
    if (label.reason.empty()) {
        label.reason = "No suspicious indicators detected";
    }

    return label;
}

// ============================================================================
// steadyToUnix — convert steady_clock time point to Unix time_t
//
// steady_clock has no fixed epoch, but we can anchor it to system_clock
// by recording a pair (steady_ref, sys_ref) the first time this is called.
// All subsequent conversions use the same offset.
// ============================================================================
time_t PrivacyClassifier::steadyToUnix(std::chrono::steady_clock::time_point tp) {
    using namespace std::chrono;

    // Calibration snapshot — recorded once at first call
    static std::once_flag flag;
    static steady_clock::time_point steady_ref;
    static time_t                   unix_ref;
    std::call_once(flag, [](){
        steady_ref = steady_clock::now();
        unix_ref   = std::time(nullptr);
    });

    // Signed delta in seconds from the reference snapshot
    auto delta_s = duration_cast<seconds>(tp - steady_ref).count();
    return unix_ref + static_cast<time_t>(delta_s);
}

// ============================================================================
// localHour — extract the hour component (0–23) from a time_t in local time
// ============================================================================
int PrivacyClassifier::localHour(time_t t) {
    struct tm local_tm{};
#ifdef _WIN32
    localtime_s(&local_tm, &t);
#else
    localtime_r(&t, &local_tm);
#endif
    return local_tm.tm_hour;
}

} // namespace NetShadow
