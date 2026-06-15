#include "report_generator.h"
#include "report_template.h"
#include <fstream>
#include <iostream>
#include <sstream>
#include <algorithm>
#include <iomanip>

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shellapi.h>

namespace NetShadow {

// ============================================================================
// Main generation entry point
// ============================================================================
bool ReportGenerator::generate(const std::vector<LabelledFlow>& flows,
                               const CaptureMetadata&           meta,
                               const std::string&               output_path) {
    std::string html = buildHTML(flows, meta);

    std::ofstream out(output_path);
    if (!out.is_open()) {
        std::cerr << "[ReportGen] Error: Cannot open " << output_path << " for writing.\n";
        return false;
    }
    out << html;
    out.close();

    std::cout << "[ReportGen] Wrote HTML report to " << output_path << "\n";
    openInBrowser(output_path);
    return true;
}

// ============================================================================
// HTML Builder — replaces all {{PLACEHOLDERS}} in the template
// ============================================================================
std::string ReportGenerator::buildHTML(const std::vector<LabelledFlow>& flows,
                                       const CaptureMetadata&           meta) {
    std::string html = REPORT_TEMPLATE_HTML;

    auto cat_stats = buildCategoryStats(flows);
    auto dom_stats = buildDomainStats(flows);
    auto timeline  = buildTimeline(flows, meta.start_time);

    // --- Totals ---
    uint64_t total_sent = 0, total_recv = 0;
    size_t trackers = 0, suspicious = 0;
    for (const auto& f : flows) {
        total_sent += f.conn.bytes_out;
        total_recv += f.conn.bytes_in;
        if (f.label.suspicion_score >= 70) suspicious++;
        if (f.label.category == DomainCategory::ADVERTISING ||
            f.label.category == DomainCategory::ANALYTICS ||
            f.label.category == DomainCategory::SOCIAL_TRACKER ||
            f.label.category == DomainCategory::TELEMETRY) {
            trackers++;
        }
    }

    // --- Category Arrays (for pie chart) ---
    std::vector<std::string> pie_labels, pie_colors;
    std::vector<size_t>      pie_data;
    for (const auto& [cat, stats] : cat_stats) {
        if (stats.count > 0) {
            pie_labels.push_back('"' + categoryToString(cat) + '"');
            pie_data.push_back(stats.count);
            pie_colors.push_back('"' + categoryToColor(cat) + '"');
        }
    }

    auto joinStr = [](const std::vector<std::string>& v) {
        std::string s = "[";
        for (size_t i = 0; i < v.size(); ++i) { s += v[i]; if (i < v.size()-1) s += ","; }
        return s + "]";
    };
    auto joinNum = [](const std::vector<size_t>& v) {
        std::string s = "[";
        for (size_t i = 0; i < v.size(); ++i) { s += std::to_string(v[i]); if (i < v.size()-1) s += ","; }
        return s + "]";
    };

    // --- Timeline Arrays ---
    std::vector<std::string> tl_labels;
    std::vector<size_t>      tl_data;
    for (const auto& b : timeline) {
        tl_labels.push_back('"' + formatTime(b.bucket_start) + '"');
        tl_data.push_back(b.connections);
    }
    // Simple idle bands mock for timeline: shaded area when activity is low
    // In a full implementation, we'd pull actual idle periods from SleepDetector.
    std::string tl_idle_bands = "[]";

    // --- Simple string replacement lambda ---
    auto replaceAll = [](std::string& str, const std::string& from, const std::string& to) {
        size_t start = 0;
        while ((start = str.find(from, start)) != std::string::npos) {
            str.replace(start, from.length(), to);
            start += to.length();
        }
    };

    // Apply replacements
    replaceAll(html, "{{REPORT_DATE}}",       formatDateTime(std::time(nullptr)));
    replaceAll(html, "{{INTERFACE}}",         meta.interface_name.empty() ? "unknown" : meta.interface_name);
    replaceAll(html, "{{LOCAL_IP}}",          meta.local_ip.empty() ? "unknown" : meta.local_ip);
    replaceAll(html, "{{DURATION}}",          formatDuration(meta.duration_seconds));
    replaceAll(html, "{{TOTAL_PACKETS}}",     std::to_string(meta.total_packets));
    replaceAll(html, "{{TOTAL_CONNECTIONS}}", std::to_string(flows.size()));
    replaceAll(html, "{{UNIQUE_DOMAINS}}",    std::to_string(dom_stats.size()));
    replaceAll(html, "{{DATA_SENT}}",         formatBytes(total_sent));
    replaceAll(html, "{{DATA_RECV}}",         formatBytes(total_recv));
    replaceAll(html, "{{TRACKER_COUNT}}",     std::to_string(trackers));
    replaceAll(html, "{{SUSPICIOUS_COUNT}}",  std::to_string(suspicious));

    replaceAll(html, "{{PIE_LABELS}}",        joinStr(pie_labels));
    replaceAll(html, "{{PIE_DATA}}",          joinNum(pie_data));
    replaceAll(html, "{{PIE_COLORS}}",        joinStr(pie_colors));

    replaceAll(html, "{{TABLE_ROWS}}",        buildTableRows(dom_stats));

    replaceAll(html, "{{TIMELINE_LABELS}}",   joinStr(tl_labels));
    replaceAll(html, "{{TIMELINE_DATA}}",     joinNum(tl_data));
    replaceAll(html, "{{TIMELINE_IDLE_BANDS}}", tl_idle_bands);

    replaceAll(html, "{{SUSPICION_ITEMS}}",   buildSuspicionItems(flows));

    return html;
}

// ============================================================================
// Data Aggregators
// ============================================================================
std::map<DomainCategory, ReportGenerator::CategoryStats>
ReportGenerator::buildCategoryStats(const std::vector<LabelledFlow>& flows) {
    std::map<DomainCategory, CategoryStats> map;
    for (const auto& f : flows) {
        auto& st = map[f.label.category];
        st.count++;
        st.bytes_sent += f.conn.bytes_out;
        st.bytes_recv += f.conn.bytes_in;
    }
    return map;
}

std::vector<ReportGenerator::DomainStats>
ReportGenerator::buildDomainStats(const std::vector<LabelledFlow>& flows) {
    std::map<std::string, DomainStats> map;

    for (const auto& f : flows) {
        // Use IP if no SNI
        std::string key = f.conn.sni.empty() ? DPI::FiveTuple{f.conn.tuple}.toString() : f.conn.sni;
        
        auto& st = map[key];
        st.domain = key;
        if (st.company.empty()) st.company = f.domain_info.company;
        
        // Upgrade category if we find a more severe one for this domain
        if (st.category == DomainCategory::UNKNOWN || f.label.category == DomainCategory::SUSPICIOUS) {
            st.category = f.label.category;
        }

        st.connections++;
        st.bytes_sent += f.conn.bytes_out;
        st.bytes_recv += f.conn.bytes_in;
        st.any_bg = st.any_bg || f.label.is_background;

        if (f.label.suspicion_score >= st.max_score) {
            st.max_score = f.label.suspicion_score;
            st.reason    = f.label.reason;
        }
    }

    std::vector<DomainStats> result;
    for (const auto& [k, v] : map) result.push_back(v);

    // Sort descending by suspicion score, then connections
    std::sort(result.begin(), result.end(), [](const DomainStats& a, const DomainStats& b) {
        if (a.max_score != b.max_score) return a.max_score > b.max_score;
        return a.connections > b.connections;
    });

    return result;
}

std::vector<ReportGenerator::TimeBucket>
ReportGenerator::buildTimeline(const std::vector<LabelledFlow>& flows, time_t capture_start) {
    if (flows.empty()) return {};

    const time_t BUCKET_SEC = 300; // 5 mins
    time_t end_time = capture_start;
    for (const auto& f : flows) {
        if (f.last_seen_t > end_time) end_time = f.last_seen_t;
    }

    std::vector<TimeBucket> buckets;
    for (time_t t = capture_start; t <= end_time; t += BUCKET_SEC) {
        buckets.push_back({ t, 0, "" });
    }

    for (const auto& f : flows) {
        if (f.first_seen_t < capture_start) continue;
        size_t idx = (f.first_seen_t - capture_start) / BUCKET_SEC;
        if (idx < buckets.size()) {
            buckets[idx].connections++;
        }
    }

    return buckets;
}

// ============================================================================
// HTML Generators
// ============================================================================
std::string ReportGenerator::buildTableRows(const std::vector<DomainStats>& domains) {
    std::ostringstream os;
    for (const auto& d : domains) {
        os << "<tr data-domain=\"" << htmlEscape(d.domain) << "\" "
           << "data-company=\"" << htmlEscape(d.company) << "\" "
           << "data-category=\"" << categoryToString(d.category) << "\" "
           << "data-connections=\"" << d.connections << "\" "
           << "data-sent=\"" << (d.bytes_sent / 1024.0 / 1024.0) << "\" "
           << "data-recv=\"" << (d.bytes_recv / 1024.0 / 1024.0) << "\" "
           << "data-score=\"" << d.max_score << "\" "
           << "data-bg=\"" << (d.any_bg ? "1" : "0") << "\">\n";
        
        os << "  <td class=\"domain-cell\">" << htmlEscape(d.domain);
        if (!d.company.empty()) {
            os << "<div class=\"company\">" << htmlEscape(d.company) << "</div>";
        }
        os << "</td>\n";
        
        os << "  <td>" << htmlEscape(d.company) << "</td>\n";
        os << "  <td><span class=\"badge " << categoryBadgeClass(d.category) << "\">"
           << categoryToString(d.category) << "</span></td>\n";
        os << "  <td>" << d.connections << "</td>\n";
        os << "  <td>" << formatBytesShort(d.bytes_sent) << "</td>\n";
        os << "  <td>" << formatBytesShort(d.bytes_recv) << "</td>\n";
        
        os << "  <td class=\"score-cell\"><div class=\"score-bar-wrap\">"
           << "<div class=\"score-num\" style=\"color:" << (d.max_score>=70?"var(--red)":d.max_score>=40?"var(--orange)":"var(--text-primary)") << "\">" << d.max_score << "</div>"
           << "<div class=\"score-bar-bg\"><div class=\"score-bar-fill\" style=\"width:" << d.max_score << "%;background:" << (d.max_score>=70?"var(--red)":d.max_score>=40?"var(--orange)":"var(--cat-productive)") << "\"></div></div>"
           << "</div></td>\n";
           
        os << "  <td><span class=\"bg-pill " << (d.any_bg ? "bg-yes" : "bg-no") << "\">"
           << (d.any_bg ? "YES" : "NO") << "</span></td>\n";
           
        os << "</tr>\n";
    }
    return os.str();
}

std::string ReportGenerator::buildSuspicionItems(const std::vector<LabelledFlow>& flows) {
    // Sort flows by suspicion descending
    std::vector<const LabelledFlow*> sorted;
    for (const auto& f : flows) {
        if (f.label.suspicion_score > 0) {
            sorted.push_back(&f);
        }
    }
    std::sort(sorted.begin(), sorted.end(), [](const LabelledFlow* a, const LabelledFlow* b){
        return a->label.suspicion_score > b->label.suspicion_score;
    });

    std::ostringstream os;
    int count = 0;
    for (const auto* f : sorted) {
        if (++count > 15) break;

        std::string name = f->conn.sni.empty() ? DPI::FiveTuple{f->conn.tuple}.toString() : f->conn.sni;
        
        os << "<div class=\"sus-card\">\n"
           << "  <div class=\"sus-card-header\">\n"
           << "    <div class=\"warning-icons\">" << warningIcons(f->label.suspicion_score) << "</div>\n"
           << "    <div>\n"
           << "      <div class=\"sus-domain\">" << htmlEscape(name) << "</div>\n"
           << "      <div class=\"sus-company\">" << htmlEscape(f->domain_info.company) << "</div>\n"
           << "    </div>\n"
           << "    <div class=\"sus-score-chip\">" << f->label.suspicion_score << " / 100</div>\n"
           << "  </div>\n"
           << "  <div class=\"sus-reason\">" << htmlEscape(f->label.reason) << "</div>\n"
           << "  <div class=\"sus-stats\">\n"
           << "    <div class=\"sus-stat\">Time: <span>" << formatTime(f->first_seen_t) << "</span></div>\n"
           << "    <div class=\"sus-stat\">Sent: <span>" << formatBytes(f->conn.bytes_out) << "</span></div>\n"
           << "  </div>\n"
           << "</div>\n";
    }
    
    if (count == 0) {
        return "<div style=\"grid-column:1/-1;text-align:center;color:var(--text-muted);padding:40px;\">No suspicious flows detected.</div>";
    }
    
    return os.str();
}

// ============================================================================
// Formatting Helpers
// ============================================================================
std::string ReportGenerator::formatBytes(uint64_t bytes) {
    if (bytes < 1024) return std::to_string(bytes) + " B";
    if (bytes < 1024 * 1024) {
        std::ostringstream os; os << std::fixed << std::setprecision(1) << (bytes / 1024.0) << " KB"; return os.str();
    }
    std::ostringstream os; os << std::fixed << std::setprecision(2) << (bytes / 1024.0 / 1024.0) << " MB"; return os.str();
}

std::string ReportGenerator::formatBytesShort(uint64_t bytes) {
    std::ostringstream os; os << std::fixed << std::setprecision(3) << (bytes / 1024.0 / 1024.0); return os.str();
}

std::string ReportGenerator::formatDuration(uint32_t seconds) {
    uint32_t m = seconds / 60;
    uint32_t s = seconds % 60;
    std::ostringstream os;
    if (m > 0) os << m << "m ";
    os << s << "s";
    return os.str();
}

std::string ReportGenerator::formatTime(time_t t) {
    struct tm local_tm{};
#ifdef _WIN32
    localtime_s(&local_tm, &t);
#else
    localtime_r(&t, &local_tm);
#endif
    char buf[16];
    strftime(buf, sizeof(buf), "%H:%M", &local_tm);
    return buf;
}

std::string ReportGenerator::formatDateTime(time_t t) {
    struct tm local_tm{};
#ifdef _WIN32
    localtime_s(&local_tm, &t);
#else
    localtime_r(&t, &local_tm);
#endif
    char buf[64];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &local_tm);
    return buf;
}

std::string ReportGenerator::htmlEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch(c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out += c; break;
        }
    }
    return out;
}

std::string ReportGenerator::categoryBadgeClass(DomainCategory cat) {
    switch (cat) {
        case DomainCategory::PRODUCTIVE:     return "badge-productive";
        case DomainCategory::ADVERTISING:    return "badge-advertising";
        case DomainCategory::ANALYTICS:      return "badge-analytics";
        case DomainCategory::TELEMETRY:      return "badge-telemetry";
        case DomainCategory::SOCIAL_TRACKER: return "badge-social";
        case DomainCategory::CDN:            return "badge-cdn";
        case DomainCategory::SUSPICIOUS:     return "badge-suspicious";
        case DomainCategory::UNKNOWN:
        default:                             return "badge-unknown";
    }
}

std::string ReportGenerator::warningIcons(int score) {
    if (score >= 90) return "&#x26A0;&#xFE0F;&#x26A0;&#xFE0F;&#x26A0;&#xFE0F;";
    if (score >= 70) return "&#x26A0;&#xFE0F;&#x26A0;&#xFE0F;";
    if (score >= 40) return "&#x26A0;&#xFE0F;";
    return "";
}

// ============================================================================
// Shell Execution
// ============================================================================
void ReportGenerator::openInBrowser(const std::string& path) {
#ifdef _WIN32
    // Convert relative to absolute for ShellExecute
    char abs_path[MAX_PATH];
    if (GetFullPathNameA(path.c_str(), MAX_PATH, abs_path, nullptr)) {
        ShellExecuteA(nullptr, "open", abs_path, nullptr, nullptr, SW_SHOWNORMAL);
    }
#else
    std::string cmd = "open " + path; // macOS
    // std::string cmd = "xdg-open " + path; // linux
    system(cmd.c_str());
#endif
}

} // namespace NetShadow
