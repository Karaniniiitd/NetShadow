#ifndef SLEEP_DETECTOR_H
#define SLEEP_DETECTOR_H

#include <cstdint>
#include <ctime>
#include <vector>
#include <thread>
#include <atomic>
#include <mutex>

// Windows-only: GetLastInputInfo lives in windows.h
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

namespace NetShadow {

// ============================================================================
// IdlePeriod — a recorded window when the user was idle (AFK / screen locked)
// ============================================================================
struct IdlePeriod {
    time_t start_time;      // Unix timestamp when idle state began
    time_t end_time;        // Unix timestamp when user returned (0 = still idle)
};

// ============================================================================
// SleepDetector
//
// Uses Win32 GetLastInputInfo() to measure how long since the user's last
// keyboard/mouse input.  A background thread polls every 5 seconds and
// records transitions between "active" and "idle" states.
//
// The collected IdlePeriod list lets PrivacyClassifier tag flows that occurred
// while the user was away as "background" activity.
//
// Thread-safety: all public methods are safe to call from any thread.
// ============================================================================
class SleepDetector {
public:
    // threshold_seconds — how long without input counts as "idle" (default 5 min)
    explicit SleepDetector(uint32_t idle_threshold_seconds = 300);
    ~SleepDetector();

    // Non-copyable, non-movable
    SleepDetector(const SleepDetector&)            = delete;
    SleepDetector& operator=(const SleepDetector&) = delete;

    // Start the background polling thread
    void start();

    // Stop the background polling thread (blocks until thread exits)
    void stop();

    // Returns true if the user has been idle for >= threshold seconds right now.
    // If threshold_seconds == 0, uses the value given to the constructor.
    bool isUserIdle(uint32_t threshold_seconds = 0) const;

    // Returns how many seconds since the last keyboard/mouse event right now.
    uint32_t getIdleSeconds() const;

    // Returns true if the flow (defined by its start/end Unix timestamps)
    // overlapped with any idle period for more than 50 % of its duration.
    // Used by PrivacyClassifier to flag background flows.
    bool wasIdleDuring(time_t flow_start, time_t flow_end) const;

    // Returns a snapshot of all completed idle periods recorded so far.
    std::vector<IdlePeriod> getIdlePeriods() const;

    // Returns whether the detector thread is currently running.
    bool isRunning() const { return running_.load(std::memory_order_relaxed); }

    // Returns the configured threshold
    uint32_t getThreshold() const { return idle_threshold_seconds_; }

private:
    uint32_t              idle_threshold_seconds_;

    std::atomic<bool>     running_{false};
    std::thread           thread_;

    // All idle period tracking is guarded by periods_mutex_
    mutable std::mutex    periods_mutex_;
    std::vector<IdlePeriod> idle_periods_;    // Completed idle windows
    bool                  currently_idle_{false};
    time_t                current_idle_start_{0};

    // Main loop: polls GetLastInputInfo every 5 seconds
    void run();
};

} // namespace NetShadow

#endif // SLEEP_DETECTOR_H
