#include "tracker_db.h"
#include "sleep_detector.h"
#include "privacy_classifier.h"
#include "labelled_flow_store.h"
#include "live_capture.h"
#include "report_generator.h"

#include "load_balancer.h"
#include "fast_path.h"
#include "rule_manager.h"

#include <iostream>
#include <string>
#include <vector>
#include <chrono>
#include <thread>
#include <atomic>
#include <csignal>

using namespace NetShadow;
using namespace DPI;

std::atomic<bool> g_running{true};

void signalHandler(int signum) {
    std::cout << "\n[NetShadow] Interrupt signal received. Stopping capture...\n";
    g_running.store(false);
}

void printBanner() {
    std::cout << R"(
======================================================================
  _   _      _   _____ _               _               
 | \ | |    | | / ____| |             | |              
 |  \| | ___| || (___ | |__   __ _  __| | _____      __
 | . ` |/ _ \ __\___ \| '_ \ / _` |/ _` |/ _ \ \ /\ / /
 | |\  |  __/ |_____) | | | | (_| | (_| | (_) \ V  V / 
 |_| \_|\___|\__|_____/|_| |_|\__,_|\__,_|\___/ \_/\_/  
                                                       
               NetShadow v1.0
         Personal Network Privacy Auditor
======================================================================
)" << "\n";
}

void printUsage(const char* prog) {
    std::cout << "Usage: " << prog << " [options]\n\n"
              << "Options:\n"
              << "  --duration <min>     Capture duration in minutes (default: 60)\n"
              << "  --output <path>      HTML report output path (default: report.html)\n"
              << "  --interface <name>   NIC to capture on (default: auto)\n"
              << "  --idle-threshold <s> Seconds before user is 'idle' (default: 300)\n"
              << "  --live               Print rolling summary to console\n"
              << "  --help               Show this help message\n";
}

int main(int argc, char* argv[]) {
    // ---- Parse CLI ----
    uint32_t    duration_min = 60;
    std::string output_path  = "report.html";
    std::string interface_nm = "";
    uint32_t    idle_thresh  = 300;
    bool        live_mode    = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--duration" && i + 1 < argc) {
            duration_min = std::stoul(argv[++i]);
        } else if (arg == "--output" && i + 1 < argc) {
            output_path = argv[++i];
        } else if (arg == "--interface" && i + 1 < argc) {
            interface_nm = argv[++i];
        } else if (arg == "--idle-threshold" && i + 1 < argc) {
            idle_thresh = std::stoul(argv[++i]);
        } else if (arg == "--live") {
            live_mode = true;
        } else if (arg == "--help" || arg == "-h") {
            printBanner();
            printUsage(argv[0]);
            return 0;
        }
    }

    printBanner();

    // Register signal handler for Ctrl+C
    std::signal(SIGINT, signalHandler);

    // ---- 1. Load TrackerDB ----
    std::cout << "[NetShadow] Loading tracker databases...\n";
    TrackerDB tracker_db;
    size_t db_size = tracker_db.load("data/disconnect.json", "data/easylist.txt");
    std::cout << "[NetShadow] Loaded " << db_size << " tracker domains.\n";

    // ---- 2. Start SleepDetector ----
    SleepDetector sleep_detector(idle_thresh);
    sleep_detector.start();
    std::cout << "[NetShadow] User idle detection active (threshold: " << idle_thresh << "s).\n";

    // ---- 3. Initialise classifier and store ----
    PrivacyClassifier classifier(sleep_detector);
    LabelledFlowStore flow_store;

    // ---- 4. Setup DPI Pipeline ----
    // We reuse the existing DPI multi-threaded pipeline: LBManager + FPManager
    RuleManager rule_manager; // We don't block anything, just observe
    
    // The fast path callback gets invoked whenever a flow completes/times out
    auto on_flow_complete = [&](const PacketJob& job, PacketAction action) {
        // In the existing DPI engine, there isn't a direct callback for connection CLOSE.
        // For this audit tool, we'll classify connections proactively from the FPManager stats 
        // at the end, OR modify FP to call us.
        // Wait, the instructions say: 
        // "A flow is 'complete' when connection state = CLOSED or timeout (>60s no packets)"
        // The FP threads handle timeouts internally. We need to feed connections to the flow_store.
    };

    // Wait, let's look at the existing DPI. The FastPathProcessor has ConnectionTracker.
    // We can just let DPI run, and at the end of the capture (or periodically), we pull all 
    // connections from the ConnectionTrackers!
    FPManager fp_manager(4, &rule_manager, on_flow_complete);
    LBManager lb_manager(2, 2, fp_manager.getQueuePtrs());

    fp_manager.startAll();
    lb_manager.startAll();

    // ---- 5. Start LiveCapture ----
    LiveCapture capture(lb_manager);
    if (!capture.open(interface_nm)) {
        std::cerr << "Failed to open capture interface. Ensure Npcap is installed and run as Administrator.\n";
        return 1;
    }
    
    std::cout << "[NetShadow] Starting capture for " << duration_min << " minutes...\n";
    capture.start();

    // ---- 6. Main monitoring loop ----
    auto start_time = std::chrono::steady_clock::now();
    auto end_time   = start_time + std::chrono::minutes(duration_min);
    
    auto last_live_print = start_time;

    while (g_running.load() && std::chrono::steady_clock::now() < end_time) {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        
        auto now = std::chrono::steady_clock::now();
        
        if (live_mode && (now - last_live_print >= std::chrono::seconds(30))) {
            last_live_print = now;
            
            // Poll connections
            size_t total_conn = 0;
            for (int i=0; i < fp_manager.getNumFPs(); ++i) {
                total_conn += fp_manager.getFP(i).getConnectionTracker().getActiveCount();
            }
            
            auto stats = capture.getStats();
            
            time_t t = std::time(nullptr);
            char tbuf[16];
            struct tm lt{};
#ifdef _WIN32
            localtime_s(&lt, &t);
#else
            localtime_r(&t, &lt);
#endif
            strftime(tbuf, sizeof(tbuf), "%H:%M", &lt);

            std::cout << "[" << tbuf << "] " 
                      << total_conn << " active flows | " 
                      << (stats.bytes_captured / 1024) << " KB captured | "
                      << "idle: " << (sleep_detector.isUserIdle() ? "yes" : "no") << "\n";
        }
    }

    // ---- 7. Shutdown & Generate Report ----
    std::cout << "\n[NetShadow] Stopping capture...\n";
    capture.stop();
    lb_manager.stopAll();
    fp_manager.stopAll();
    sleep_detector.stop();

    std::cout << "[NetShadow] Aggregating connections...\n";
    
    // Pull ALL connections from all FP threads and put them in flow_store
    for (int i=0; i < fp_manager.getNumFPs(); ++i) {
        auto conns = fp_manager.getFP(i).getConnectionTracker().getAllConnections();
        for (const auto& conn : conns) {
            flow_store.addConnection(conn, tracker_db, classifier);
        }
    }

    std::cout << "[NetShadow] Captured " << flow_store.size() << " flows.\n";
    std::cout << "[NetShadow] Generating HTML report...\n";

    CaptureMetadata meta;
    meta.interface_name   = capture.getInterfaceName();
    meta.local_ip         = capture.getLocalIP();
    meta.start_time       = capture.getStartTime();
    meta.duration_seconds = static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - start_time).count());
    
    auto stats = capture.getStats();
    meta.total_packets   = stats.packets_captured;
    meta.dropped_packets = stats.packets_dropped;

    ReportGenerator::generate(flow_store.snapshot(), meta, output_path);

    std::cout << "[NetShadow] Done. Exiting.\n";
    return 0;
}
