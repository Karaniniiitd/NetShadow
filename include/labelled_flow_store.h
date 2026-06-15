#ifndef LABELLED_FLOW_STORE_H
#define LABELLED_FLOW_STORE_H

#include "types.h"
#include "tracker_db.h"
#include "privacy_classifier.h"
#include <vector>
#include <mutex>
#include <cstddef>
#include <ctime>

namespace NetShadow {

// ============================================================================
// LabelledFlow — a completed network flow with full privacy context
// ============================================================================
struct LabelledFlow {
    DPI::Connection conn;            // Raw flow data (bytes, ports, SNI, state)
    DomainInfo      domain_info;     // Tracker-list classification
    PrivacyLabel    label;           // Privacy label + suspicion score

    // Pre-computed Unix timestamps (derived from steady_clock via calibration)
    time_t          first_seen_t = 0;
    time_t          last_seen_t  = 0;
};

// ============================================================================
// LabelledFlowStore
//
// Thread-safe store that collects LabelledFlow entries during a capture
// session.  Multiple threads can call addFlow() / addConnection()
// concurrently.
//
// Capped at MAX_FLOWS (50 000) to bound memory.
// snapshot() returns a full copy for the report generator.
// ============================================================================
class LabelledFlowStore {
public:
    // Hard cap to prevent unbounded memory growth during long captures
    static constexpr size_t MAX_FLOWS = 50'000;

    LabelledFlowStore() = default;

    // Non-copyable (holds a mutex)
    LabelledFlowStore(const LabelledFlowStore&)            = delete;
    LabelledFlowStore& operator=(const LabelledFlowStore&) = delete;

    // ------------------------------------------------------------------
    // Ingest a pre-classified flow.  Thread-safe.  Silent no-op if full.
    // ------------------------------------------------------------------
    void addFlow(LabelledFlow flow);

    // ------------------------------------------------------------------
    // Classify a raw Connection and ingest it in one step.  Thread-safe.
    // ------------------------------------------------------------------
    void addConnection(const DPI::Connection&    conn,
                       const TrackerDB&          tracker_db,
                       const PrivacyClassifier&  classifier);

    // ------------------------------------------------------------------
    // Returns a complete copy of all stored flows (for report generation).
    // Safe to call from any thread; blocks briefly while copying.
    // ------------------------------------------------------------------
    std::vector<LabelledFlow> snapshot() const;

    // Number of flows stored so far
    size_t size() const;

    // True when the store has reached MAX_FLOWS
    bool isFull() const;

    // True when no flows have been stored yet
    bool isEmpty() const;

    // Discard all stored flows (e.g., between capture sessions)
    void clear();

private:
    mutable std::mutex          mutex_;
    std::vector<LabelledFlow>   flows_;
};

} // namespace NetShadow

#endif // LABELLED_FLOW_STORE_H
