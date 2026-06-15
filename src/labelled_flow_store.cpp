#include "labelled_flow_store.h"

namespace NetShadow {

// ============================================================================
// addFlow — ingest a pre-built LabelledFlow
// ============================================================================
void LabelledFlowStore::addFlow(LabelledFlow flow) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (flows_.size() >= MAX_FLOWS) return; // Silent discard at capacity
    flows_.push_back(std::move(flow));
}

// ============================================================================
// addConnection — classify a raw Connection then store it
// ============================================================================
void LabelledFlowStore::addConnection(const DPI::Connection&   conn,
                                       const TrackerDB&         tracker_db,
                                       const PrivacyClassifier& classifier) {
    // Domain lookup (read-only, no lock needed on TrackerDB)
    DomainInfo   domain_info = tracker_db.lookup(conn.sni);
    PrivacyLabel label       = classifier.classify(conn, domain_info);

    // Convert steady_clock time points to Unix timestamps
    time_t first_t = PrivacyClassifier::steadyToUnix(conn.first_seen);
    time_t last_t  = PrivacyClassifier::steadyToUnix(conn.last_seen);

    LabelledFlow lf{
        conn,
        std::move(domain_info),
        std::move(label),
        first_t,
        last_t
    };

    addFlow(std::move(lf));
}

// ============================================================================
// snapshot — return a full copy for the report generator
// ============================================================================
std::vector<LabelledFlow> LabelledFlowStore::snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return flows_;  // vector copy — safe
}

size_t LabelledFlowStore::size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return flows_.size();
}

bool LabelledFlowStore::isFull() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return flows_.size() >= MAX_FLOWS;
}

bool LabelledFlowStore::isEmpty() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return flows_.empty();
}

void LabelledFlowStore::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    flows_.clear();
}

} // namespace NetShadow
