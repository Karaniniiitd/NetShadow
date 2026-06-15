#include "live_capture.h"
#include <iostream>
#include <cstring>
#include <algorithm>
#include <arpa/inet.h>  // inet_ntoa — available via winsock2 on Windows via pcap

// ============================================================================
// Minimal inline protocol header layouts (no dependency on packet_parser.h /
// pcap_reader.h — those live in the old namespace and pull in extra deps).
// We only need enough to extract the five-tuple for LB routing.
// ============================================================================
namespace {

#pragma pack(push, 1)

struct EthHdr {
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t ether_type; // big-endian: 0x0800 = IPv4
};

struct IPv4Hdr {
    uint8_t  ver_ihl;       // version (4) | ihl (4), ihl*4 = header bytes
    uint8_t  tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t flags_frag;
    uint8_t  ttl;
    uint8_t  protocol;      // 6=TCP, 17=UDP
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;
    // variable options follow
};

struct TCPHdr {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t  data_off;     // data offset in 32-bit words (top 4 bits)
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent;
};

struct UDPHdr {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
};

#pragma pack(pop)

constexpr uint16_t ETHERTYPE_IPv4 = 0x0800;
constexpr uint16_t ETHERTYPE_VLAN = 0x8100; // 802.1Q VLAN tag
constexpr uint8_t  IP_PROTO_TCP   = 6;
constexpr uint8_t  IP_PROTO_UDP   = 17;

// Convert network-byte-order uint32 IP to dotted-decimal string
std::string ipNetToStr(uint32_t net_ip) {
    char buf[INET_ADDRSTRLEN];
    struct in_addr addr{};
    addr.s_addr = net_ip; // already in network byte order
    inet_ntop(AF_INET, &addr, buf, sizeof(buf));
    return buf;
}

} // anonymous namespace

namespace NetShadow {

// ============================================================================
// Constructor / Destructor
// ============================================================================
LiveCapture::LiveCapture(DPI::LBManager& lb_manager)
    : lb_manager_(lb_manager)
{}

LiveCapture::~LiveCapture() {
    stop();
}

// ============================================================================
// listInterfaces — enumerate all Npcap-visible adapters
// ============================================================================
std::vector<InterfaceInfo> LiveCapture::listInterfaces() {
    std::vector<InterfaceInfo> result;

    char errbuf[PCAP_ERRBUF_SIZE]{};
    pcap_if_t* devs = nullptr;

    if (pcap_findalldevs(&devs, errbuf) != 0) {
        std::cerr << "[LiveCapture] pcap_findalldevs failed: " << errbuf << "\n";
        return result;
    }

    for (pcap_if_t* d = devs; d != nullptr; d = d->next) {
        InterfaceInfo info;
        info.name        = d->name ? d->name : "";
        info.description = d->description ? d->description : "(no description)";
        info.is_loopback = (d->flags & PCAP_IF_LOOPBACK) != 0;
        info.ip_address  = getIfaceIP(d);
        info.has_address = !info.ip_address.empty();
        result.push_back(std::move(info));
    }

    pcap_freealldevs(devs);
    return result;
}

// ============================================================================
// autoSelectInterface — pick the first non-loopback adapter with an IPv4
// ============================================================================
std::string LiveCapture::autoSelectInterface() {
    auto ifaces = listInterfaces();

    // Preference order: non-loopback + has IP > non-loopback > any
    for (const auto& iface : ifaces) {
        if (!iface.is_loopback && iface.has_address) {
            return iface.name;
        }
    }
    for (const auto& iface : ifaces) {
        if (!iface.is_loopback) {
            return iface.name;
        }
    }
    return ifaces.empty() ? "" : ifaces[0].name;
}

// ============================================================================
// getIfaceIP — extract first IPv4 address from pcap_if_t address list
// ============================================================================
std::string LiveCapture::getIfaceIP(const pcap_if_t* dev) {
    for (pcap_addr_t* a = dev->addresses; a != nullptr; a = a->next) {
        if (!a->addr) continue;
        if (a->addr->sa_family == AF_INET) {
            char buf[INET_ADDRSTRLEN];
            struct sockaddr_in* sin = reinterpret_cast<struct sockaddr_in*>(a->addr);
            inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf));
            return buf;
        }
    }
    return "";
}

// ============================================================================
// open — open the adapter and apply the BPF host filter
// ============================================================================
bool LiveCapture::open(const std::string& interface_name) {
    // Resolve interface name
    interface_name_ = interface_name.empty()
                    ? autoSelectInterface()
                    : interface_name;

    if (interface_name_.empty()) {
        std::cerr << "[LiveCapture] No suitable network interface found.\n";
        return false;
    }

    // Determine IP of chosen interface (needed for BPF filter)
    {
        char errbuf[PCAP_ERRBUF_SIZE]{};
        pcap_if_t* devs = nullptr;
        if (pcap_findalldevs(&devs, errbuf) == 0) {
            for (pcap_if_t* d = devs; d != nullptr; d = d->next) {
                if (interface_name_ == d->name) {
                    local_ip_ = getIfaceIP(d);
                    break;
                }
            }
            pcap_freealldevs(devs);
        }
    }

    // Open the adapter
    char errbuf[PCAP_ERRBUF_SIZE]{};
    handle_ = pcap_open_live(
        interface_name_.c_str(),
        65535,      // snaplen: capture full packet
        1,          // promiscuous mode
        100,        // read timeout ms (allows stop() to be responsive)
        errbuf
    );

    if (!handle_) {
        std::cerr << "[LiveCapture] pcap_open_live('" << interface_name_
                  << "') failed: " << errbuf << "\n";
        return false;
    }

    // Apply BPF host filter if we have a local IP
    if (!local_ip_.empty()) {
        std::string filter = "host " + local_ip_;
        if (!applyBPFFilter(filter)) {
            // Non-fatal: we can still capture (just without filtering)
            std::cerr << "[LiveCapture] Warning: BPF filter '"
                      << filter << "' could not be applied — capturing all traffic.\n";
        } else {
            std::cout << "[LiveCapture] BPF filter: " << filter << "\n";
        }
    }

    std::cout << "[LiveCapture] Opened interface: " << interface_name_ << "\n";
    if (!local_ip_.empty())
        std::cout << "[LiveCapture] Local IP: " << local_ip_ << "\n";

    return true;
}

// ============================================================================
// applyBPFFilter
// ============================================================================
bool LiveCapture::applyBPFFilter(const std::string& expr) {
    struct bpf_program fp{};
    bpf_u_int32 net = 0;

    if (pcap_compile(handle_, &fp, expr.c_str(), 1 /*optimize*/, net) != 0) {
        std::cerr << "[LiveCapture] pcap_compile failed: " << pcap_geterr(handle_) << "\n";
        return false;
    }
    if (pcap_setfilter(handle_, &fp) != 0) {
        std::cerr << "[LiveCapture] pcap_setfilter failed: " << pcap_geterr(handle_) << "\n";
        pcap_freecode(&fp);
        return false;
    }
    pcap_freecode(&fp);
    return true;
}

// ============================================================================
// start / stop
// ============================================================================
void LiveCapture::start() {
    if (running_.load() || !handle_) return;
    start_time_  = std::time(nullptr);
    running_.store(true);
    capture_thread_ = std::thread(&LiveCapture::captureLoop, this);
}

void LiveCapture::stop() {
    running_.store(false);

    // pcap_breakloop() wakes up pcap_loop() / pcap_next_ex()
    if (handle_) {
        pcap_breakloop(handle_);
    }

    if (capture_thread_.joinable()) {
        capture_thread_.join();
    }

    if (handle_) {
        pcap_close(handle_);
        handle_ = nullptr;
    }
}

// ============================================================================
// captureLoop — background thread: uses pcap_next_ex for polled capture
// so that stop() remains responsive even with a 100 ms read timeout.
// ============================================================================
void LiveCapture::captureLoop() {
    struct pcap_pkthdr* header  = nullptr;
    const u_char*       pkt_data = nullptr;

    while (running_.load()) {
        int rc = pcap_next_ex(handle_, &header, &pkt_data);

        if (rc == 0) {
            // Timeout expired — check running_ and retry
            continue;
        }
        if (rc == PCAP_ERROR_BREAK || rc < 0) {
            // pcap_breakloop() called or error
            break;
        }
        // rc == 1: packet available
        dispatchPacket(header, pkt_data);
    }

    // Update drop stats from pcap kernel buffer on the way out
    struct pcap_stat ps{};
    if (pcap_stats(handle_, &ps) == 0) {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        stats_.packets_dropped = ps.ps_drop;
    }
}

// ============================================================================
// dispatchPacket — parse minimal headers, build PacketJob, send to LBManager
// ============================================================================
void LiveCapture::dispatchPacket(const struct pcap_pkthdr* header,
                                  const u_char*             pkt) {
    DPI::PacketJob job;
    if (!buildPacketJob(header, pkt, job)) {
        return; // Non-IP or malformed — discard silently
    }

    // Update stats (lock for one cache-line write)
    {
        std::lock_guard<std::mutex> lock(stats_mutex_);
        ++stats_.packets_captured;
        stats_.bytes_captured   += header->caplen;
        stats_.last_packet_time = header->ts.tv_sec;
    }

    // Route to the correct LB thread (consistent hash on five-tuple)
    lb_manager_.getLBForPacket(job.tuple).getInputQueue().push(std::move(job));
}

// ============================================================================
// buildPacketJob — inline minimal Ethernet/IP/TCP/UDP parsing
//
// Fills FiveTuple, timestamps, raw data, and transport offsets.
// Returns false for non-IPv4, non-TCP/UDP, or truncated frames.
// ============================================================================
bool LiveCapture::buildPacketJob(const struct pcap_pkthdr* header,
                                  const u_char*             pkt,
                                  DPI::PacketJob&           job) {
    const size_t cap_len = header->caplen;
    if (cap_len < sizeof(EthHdr)) return false;

    // ---- Ethernet ----
    const EthHdr* eth     = reinterpret_cast<const EthHdr*>(pkt);
    uint16_t      ether_t = ntohs(eth->ether_type);
    size_t        offset  = sizeof(EthHdr);

    // Handle 802.1Q VLAN tag (4 extra bytes)
    if (ether_t == ETHERTYPE_VLAN) {
        if (cap_len < offset + 4) return false;
        ether_t  = ntohs(*reinterpret_cast<const uint16_t*>(pkt + offset + 2));
        offset  += 4;
    }

    if (ether_t != ETHERTYPE_IPv4) return false;

    // ---- IPv4 ----
    if (cap_len < offset + sizeof(IPv4Hdr)) return false;
    const IPv4Hdr* ip = reinterpret_cast<const IPv4Hdr*>(pkt + offset);

    uint8_t  ihl       = (ip->ver_ihl & 0x0F) * 4; // header length in bytes
    uint8_t  protocol  = ip->protocol;
    uint32_t src_ip    = ip->src_ip;  // network byte order
    uint32_t dst_ip    = ip->dst_ip;

    size_t ip_offset = offset;
    offset += ihl;

    if (protocol != IP_PROTO_TCP && protocol != IP_PROTO_UDP) return false;
    if (cap_len < offset + 4) return false; // need at least src+dst port

    // ---- TCP or UDP ports ----
    uint16_t src_port, dst_port;
    uint8_t  tcp_flags   = 0;
    size_t   trans_offset = offset;
    size_t   payload_off  = 0;

    if (protocol == IP_PROTO_TCP) {
        if (cap_len < offset + sizeof(TCPHdr)) return false;
        const TCPHdr* tcp = reinterpret_cast<const TCPHdr*>(pkt + offset);
        src_port  = ntohs(tcp->src_port);
        dst_port  = ntohs(tcp->dst_port);
        tcp_flags = tcp->flags;
        uint8_t tcp_hdr_len = ((tcp->data_off >> 4) & 0x0F) * 4;
        payload_off = offset + tcp_hdr_len;
    } else { // UDP
        if (cap_len < offset + sizeof(UDPHdr)) return false;
        const UDPHdr* udp = reinterpret_cast<const UDPHdr*>(pkt + offset);
        src_port    = ntohs(udp->src_port);
        dst_port    = ntohs(udp->dst_port);
        payload_off = offset + sizeof(UDPHdr);
    }

    // ---- Build FiveTuple (host byte order IPs, already host byte order ports) ----
    DPI::FiveTuple tuple;
    tuple.src_ip   = ntohl(src_ip);
    tuple.dst_ip   = ntohl(dst_ip);
    tuple.src_port = src_port;
    tuple.dst_port = dst_port;
    tuple.protocol = protocol;

    // ---- Populate PacketJob ----
    job.packet_id       = next_packet_id_.fetch_add(1, std::memory_order_relaxed);
    job.tuple           = tuple;
    job.ts_sec          = static_cast<uint32_t>(header->ts.tv_sec);
    job.ts_usec         = static_cast<uint32_t>(header->ts.tv_usec);
    job.tcp_flags       = tcp_flags;
    job.eth_offset      = 0;
    job.ip_offset       = ip_offset;
    job.transport_offset = trans_offset;
    job.payload_offset  = payload_off;

    // Copy full frame into job's owned buffer
    job.data.assign(pkt, pkt + cap_len);
    job.payload_length = (payload_off < cap_len) ? (cap_len - payload_off) : 0;
    job.payload_data   = job.payload_length > 0
                       ? job.data.data() + payload_off
                       : nullptr;

    return true;
}

// ============================================================================
// getStats — thread-safe statistics snapshot
// ============================================================================
LiveCapture::CaptureStats LiveCapture::getStats() const {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    return stats_;
}

} // namespace NetShadow
