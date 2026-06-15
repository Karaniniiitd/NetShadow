#ifndef REPORT_GENERATOR_H
#define REPORT_GENERATOR_H

#include "labelled_flow_store.h"
#include <string>
#include <vector>
#include <map>
#include <ctime>

namespace NetShadow {

// ============================================================================
// CaptureMetadata — session-level info passed into the report generator
// ============================================================================
struct CaptureMetadata {
    std::string interface_name;      // pcap device name
    std::string local_ip;            // Device IPv4 address
    time_t      start_time      = 0; // Unix timestamp when capture started
    uint32_t    duration_seconds = 0;// Actual capture duration
    uint64_t    total_packets   = 0; // Total raw packets captured
    uint64_t    dropped_packets = 0; // Dropped by pcap kernel buffer
};

// ============================================================================
// ReportGenerator
//
// Static utility class.  Takes a vector<LabelledFlow> and CaptureMetadata,
// builds a self-contained HTML string from report_template.h (replacing all
// {{PLACEHOLDER}} markers), writes it to output_path, then auto-opens it
// in the default browser via ShellExecuteA.
// ============================================================================
class ReportGenerator {
public:
    // Generate and write the HTML report.  Returns true on success.
    static bool generate(const std::vector<LabelledFlow>& flows,
                         const CaptureMetadata&           meta,
                         const std::string&               output_path);

private:
    // ---- Aggregated statistics helpers ----

    // Per-category totals
    struct CategoryStats {
        size_t   count      = 0;
        uint64_t bytes_sent = 0;
        uint64_t bytes_recv = 0;
    };

    // Per-domain totals (for the sortable table)
    struct DomainStats {
        std::string    domain;
        std::string    company;
        DomainCategory category     = DomainCategory::UNKNOWN;
        size_t         connections  = 0;
        uint64_t       bytes_sent   = 0;
        uint64_t       bytes_recv   = 0;
        int            max_score    = 0;
        bool           any_bg       = false;
        std::string    reason;       // reason from the highest-score flow
    };

    // 5-minute timeline bucket
    struct TimeBucket {
        time_t      bucket_start  = 0;
        size_t      connections   = 0;
        std::string top_domain;
    };

    // ---- Build steps ----
    static std::map<DomainCategory, CategoryStats>
        buildCategoryStats(const std::vector<LabelledFlow>& flows);

    static std::vector<DomainStats>
        buildDomainStats(const std::vector<LabelledFlow>& flows);

    static std::vector<TimeBucket>
        buildTimeline(const std::vector<LabelledFlow>& flows,
                      time_t                           capture_start);

    // ---- HTML assembly ----
    static std::string buildHTML(const std::vector<LabelledFlow>& flows,
                                 const CaptureMetadata&           meta);

    static std::string buildTableRows(const std::vector<DomainStats>& domains);

    static std::string buildSuspicionItems(const std::vector<LabelledFlow>& flows);

    // ---- Formatting helpers ----
    static std::string formatBytes(uint64_t bytes);
    static std::string formatBytesShort(uint64_t bytes); // MB string for table
    static std::string formatDuration(uint32_t seconds);
    static std::string formatTime(time_t t);             // HH:MM
    static std::string formatDateTime(time_t t);         // YYYY-MM-DD HH:MM:SS
    static std::string jsonEscape(const std::string& s); // JSON string safe
    static std::string htmlEscape(const std::string& s); // HTML entity encode

    // Badge CSS class for a category
    static std::string categoryBadgeClass(DomainCategory cat);

    // Warning icon string scaled to score (1–3 ⚠️ icons)
    static std::string warningIcons(int score);

    // ---- Browser launch ----
    static void openInBrowser(const std::string& path);
};

} // namespace NetShadow

#endif // REPORT_GENERATOR_H
