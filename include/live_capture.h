#ifndef LIVE_CAPTURE_H
#define LIVE_CAPTURE_H

#include "types.h"
#include "thread_safe_queue.h"
#include "load_balancer.h"

// Npcap / WinPcap SDK headers
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define HAVE_REMOTE
#include <pcap.h>

#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <mutex>
#include <cstdint>
#include <ctime>

namespace NetShadow {

// ============================================================================
// InterfaceInfo — metadata for one network adapter
// ============================================================================
struct InterfaceInfo {
    std::string name;           // Internal Npcap device name (\Device\NPF_...)
    std::string description;    // Human-readable adapter description
    std::string ip_address;     // Primary IPv4 address ("192.168.1.x" etc.)
    bool        is_loopback = false;
    bool        has_address = false; // True when ip_address is non-empty
};

// ============================================================================
// LiveCapture
//
// Replaces PcapReader for live network-interface capture using Npcap on Windows.
//
// Responsibilities:
//   1. Enumerate all Npcap-visible adapters (listInterfaces)
//   2. Auto-select the first non-loopback adapter with an assigned IP
//      (or accept an explicit interface name via --interface flag)
//   3. Open the adapter in promiscuous mode, snaplen=65535
//   4. Apply BPF filter "host <local_ip>" — captures only this device's traffic
//   5. For every captured packet:
//      a. Do minimal inline Ethernet/IP/TCP/UDP header parsing to fill FiveTuple
//      b. Build a PacketJob and push it to the correct LB thread queue
//         via LBManager::getLBForPacket()
//
// Thread model: captureLoop() runs in a single background thread.
// Packet ingestion into the LBManager is entirely from that thread —
// no additional locking needed for the Npcap handle.
//
// Statistics (packets_captured, bytes_captured, etc.) are updated by the
// capture thread but readable from any thread via getStats().
// ============================================================================
class LiveCapture {
public:
    explicit LiveCapture(DPI::LBManager& lb_manager);
    ~LiveCapture();

    // Non-copyable / non-movable
    LiveCapture(const LiveCapture&)            = delete;
    LiveCapture& operator=(const LiveCapture&) = delete;

    // ------------------------------------------------------------------
    // Interface discovery
    // ------------------------------------------------------------------

    // Returns info for every Npcap-visible adapter on this machine.
    static std::vector<InterfaceInfo> listInterfaces();

    // Auto-select the best adapter: first non-loopback with a valid IPv4.
    // Returns the pcap device name string, or "" on failure.
    static std::string autoSelectInterface();

    // ------------------------------------------------------------------
    // Lifecycle
    // ------------------------------------------------------------------

    // Open an adapter for capture.
    //   interface_name : pcap device name; if empty, auto-selects.
    // Returns false and prints an error on failure.
    bool open(const std::string& interface_name = "");

    // Start the background capture thread.  Call after open().
    void start();

    // Stop capture gracefully: sets stop flag, waits for thread, closes handle.
    void stop();

    // ------------------------------------------------------------------
    // Queries (safe to call from any thread)
    // ------------------------------------------------------------------

    bool               isRunning()       const { return running_.load(); }
    const std::string& getInterfaceName()const { return interface_name_; }
    const std::string& getLocalIP()      const { return local_ip_; }
    time_t             getStartTime()    const { return start_time_; }

    // Capture statistics snapshot
    struct CaptureStats {
        uint64_t packets_captured = 0;
        uint64_t packets_dropped  = 0; // Dropped by pcap kernel buffer
        uint64_t bytes_captured   = 0;
        time_t   last_packet_time = 0;
    };
    CaptureStats getStats() const;

private:
    DPI::LBManager& lb_manager_;

    pcap_t*      handle_   = nullptr;
    std::string  interface_name_;
    std::string  local_ip_;
    time_t       start_time_ = 0;

    std::atomic<bool>  running_{false};
    std::thread        capture_thread_;

    // Statistics — written by capture thread, read by stats thread
    mutable std::mutex stats_mutex_;
    CaptureStats       stats_;
    std::atomic<uint32_t> next_packet_id_{0};

    // ---- Internal helpers ----

    // Background loop: calls pcap_loop / pcap_next_ex
    void captureLoop();

    // Static Npcap callback — user arg is 'this'
    static void packetHandler(u_char*                   user,
                               const struct pcap_pkthdr* header,
                               const u_char*             pkt);

    // Process one raw captured frame: parse headers, build & dispatch PacketJob
    void dispatchPacket(const struct pcap_pkthdr* header, const u_char* pkt);

    // Build a PacketJob from raw bytes; returns false if not IP/TCP/UDP
    bool buildPacketJob(const struct pcap_pkthdr* header,
                        const u_char*             pkt,
                        DPI::PacketJob&           out_job);

    // Apply a BPF filter string to the open handle
    bool applyBPFFilter(const std::string& expr);

    // Helper: retrieve IPv4 address string for a named pcap interface
    static std::string getIfaceIP(const pcap_if_t* dev);
};

} // namespace NetShadow

#endif // LIVE_CAPTURE_H
