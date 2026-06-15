# NetShadow v1.0 — Personal Privacy Auditor

NetShadow is a personal network privacy audit tool written in C++ that captures live network traffic on Windows and generates a rich, self-contained HTML report showing what your device is doing behind your back.

It identifies hidden advertising trackers, analytics services, telemetry, and background uploads that occur while you are away from the keyboard.

## Features
- **Live Traffic Capture**: Uses Npcap to passively monitor network activity on your active interface.
- **Tracker Detection**: Cross-references SNI/Domains against the Disconnect.me tracker list and EasyList.
- **Sleep/Idle Detection**: Uses Win32 APIs to detect when you are AFK and flags network activity that happens while you're not actively using the device.
- **Suspicion Scoring**: Automatically scores connections based on multiple heuristics: known tracker lists, raw IP connections (no SNI), unusual hours (1 AM - 5 AM), heavy outbound uploads, and background activity.
- **Rich HTML Report**: Outputs a single, self-contained HTML file with charts, sortable tables, and colored suspicion badges.

## Prerequisites

1. **Windows OS** (relies on Win32 API for idle detection).
2. **Npcap**:
   - Download and install [Npcap](https://npcap.com/).
   - **Important**: During installation, check the box for *"Install Npcap in WinPcap API-compatible mode"*.
3. **Npcap SDK**:
   - Download the Npcap SDK from https://npcap.com/#download.
   - Extract it to a folder named `npcap-sdk/` in the project root.
4. **CMake** (3.16+) and a C++17 compatible compiler (e.g. MSVC).

## Setting up the Data Files

NetShadow uses two public tracker lists to classify domains. You need to download them and place them in the `data/` directory:

1. Create a `data` folder in the project root if it doesn't exist.
2. **disconnect.json**: Download from https://disconnect.me/trackerprotection (or find a mirror of the Disconnect open source list). Save it as `data/disconnect.json`.
3. **easylist.txt**: Download from https://easylist.to/easylist/easylist.txt. Save it as `data/easylist.txt`.

*(Note: Dummy placeholder files are provided, but for real auditing you must download the actual lists).*

## Build Instructions

```bash
mkdir build
cd build
cmake ..
cmake --build . --config Release
```

## Running NetShadow

NetShadow requires **Administrator privileges** to capture raw network packets. 
Open an Administrator command prompt or PowerShell.

```bash
# Capture traffic for 60 minutes and print live updates
.\Release\netshadow.exe --duration 60 --live

# Capture on a specific interface and output to custom file
.\Release\netshadow.exe --duration 15 --output my_audit.html --interface \Device\NPF_{...}

# View help and all options
.\Release\netshadow.exe --help
```

### Options
- `--duration <min>` : How long to capture (default: 60 minutes)
- `--output <path>` : Path to the generated HTML report (default: `report.html`)
- `--interface <name>` : Specific Npcap device name (default: auto-detect)
- `--idle-threshold <s>` : Seconds of no input before user is considered idle (default: 300)
- `--live` : Print a rolling summary to the console while capturing

## How it Works

NetShadow intercepts packets, extracts the TLS Server Name Indication (SNI) to get the domain name, and feeds it through the `PrivacyClassifier`. At the end of the capture duration, a snapshot of all tracked flows is exported to the `ReportGenerator` which injects the data into an offline-ready HTML dashboard template.

## Dependencies

- **Npcap** for packet capture
- **nlohmann/json** (fetched automatically via CMake)
- **Chart.js** (loaded via CDN in the HTML report, with a canvas fallback for offline viewing)
