#include "sleep_detector.h"
#include <iostream>
#include <algorithm>
#include <chrono>

namespace NetShadow {

SleepDetector::SleepDetector(uint32_t idle_threshold_seconds)
    : idle_threshold_seconds_(idle_threshold_seconds)
{}

SleepDetector::~SleepDetector() {
    stop();
}

void SleepDetector::start() {
    if (running_.load()) return;
    running_.store(true);
    thread_ = std::thread(&SleepDetector::run, this);
}

void SleepDetector::stop() {
    running_.store(false);
    if (thread_.joinable()) {
        thread_.join();
    }

    // Seal any open idle period when detector shuts down
    std::lock_guard<std::mutex> lock(periods_mutex_);
    if (currently_idle_ && current_idle_start_ != 0) {
        IdlePeriod p;
        p.start_time = current_idle_start_;
        p.end_time   = std::time(nullptr);
        idle_periods_.push_back(p);
        currently_idle_    = false;
        current_idle_start_ = 0;
    }
}

bool SleepDetector::isUserIdle(uint32_t threshold_seconds) const {
    if (threshold_seconds == 0) threshold_seconds = idle_threshold_seconds_;
    return getIdleSeconds() >= threshold_seconds;
}

uint32_t SleepDetector::getIdleSeconds() const {
    // GetLastInputInfo returns the tick count of the last input event.
    // The difference from GetTickCount() gives idle time in milliseconds.
    LASTINPUTINFO lii{};
    lii.cbSize = sizeof(LASTINPUTINFO);
    if (!GetLastInputInfo(&lii)) {
        return 0;
    }
    DWORD current_tick = GetTickCount();
    DWORD idle_ms      = current_tick - lii.dwTime;
    return static_cast<uint32_t>(idle_ms / 1000UL);
}

bool SleepDetector::wasIdleDuring(time_t flow_start, time_t flow_end) const {
    // Guard against zero-duration or reversed flows
    if (flow_end <= flow_start) flow_end = flow_start + 1;
    double flow_duration = static_cast<double>(flow_end - flow_start);

    std::lock_guard<std::mutex> lock(periods_mutex_);

    // Also consider any ongoing idle period
    std::vector<IdlePeriod> all_periods = idle_periods_;
    if (currently_idle_ && current_idle_start_ != 0) {
        all_periods.push_back({ current_idle_start_, std::time(nullptr) });
    }

    double overlap_secs = 0.0;
    for (const auto& period : all_periods) {
        time_t p_end   = (period.end_time != 0) ? period.end_time : std::time(nullptr);
        time_t ovl_s   = std::max(flow_start, period.start_time);
        time_t ovl_e   = std::min(flow_end,   p_end);
        if (ovl_e > ovl_s) {
            overlap_secs += static_cast<double>(ovl_e - ovl_s);
        }
    }

    // Consider "background" if the flow overlapped with idle time > 50 %
    return (overlap_secs / flow_duration) >= 0.50;
}

std::vector<IdlePeriod> SleepDetector::getIdlePeriods() const {
    std::lock_guard<std::mutex> lock(periods_mutex_);
    return idle_periods_;
}

void SleepDetector::run() {
    while (running_.load()) {
        uint32_t idle_secs = getIdleSeconds();
        time_t   now       = std::time(nullptr);

        {
            std::lock_guard<std::mutex> lock(periods_mutex_);

            if (idle_secs >= idle_threshold_seconds_) {
                // --- Transition: active → idle ---
                if (!currently_idle_) {
                    currently_idle_    = true;
                    // Back-calculate when the idle period actually started
                    current_idle_start_ = now - static_cast<time_t>(idle_secs);
                }
                // (already idle — no state change needed)
            } else {
                // --- Transition: idle → active ---
                if (currently_idle_) {
                    IdlePeriod p;
                    p.start_time = current_idle_start_;
                    p.end_time   = now;
                    idle_periods_.push_back(p);
                    currently_idle_    = false;
                    current_idle_start_ = 0;
                }
                // (already active — no state change needed)
            }
        }

        // Sleep in 100ms slices so stop() is responsive
        for (int i = 0; i < 50 && running_.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
}

} // namespace NetShadow
