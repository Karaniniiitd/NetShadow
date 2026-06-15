cmake_minimum_required(VERSION 3.16)
project(NetShadow VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ============================================================================
# Fetch nlohmann/json (header-only, for parsing Disconnect.me JSON)
# ============================================================================
include(FetchContent)
FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG        v3.11.3
    GIT_SHALLOW    TRUE
)
FetchContent_MakeAvailable(nlohmann_json)

# ============================================================================
# Npcap SDK — extract to npcap-sdk/ in project root
# Download from: https://npcap.com/#download  (SDK zip)
# ============================================================================
set(NPCAP_SDK_DIR "${CMAKE_SOURCE_DIR}/npcap-sdk"
    CACHE PATH "Path to the Npcap SDK directory (contains Include/ and Lib/)")

if(NOT EXISTS "${NPCAP_SDK_DIR}/Include/pcap.h")
    message(WARNING
        "Npcap SDK not found at ${NPCAP_SDK_DIR}.\n"
        "Download the SDK from https://npcap.com/#download and extract it to npcap-sdk/")
endif()

# ============================================================================
# Source files — existing DPI engine files kept, pcap_reader/main_dpi replaced
# ============================================================================
set(SOURCES
    # ---- NEW NetShadow components ----
    src/main.cpp
    src/live_capture.cpp
    src/tracker_db.cpp
    src/privacy_classifier.cpp
    src/sleep_detector.cpp
    src/labelled_flow_store.cpp
    src/report_generator.cpp

    # ---- Existing DPI engine (unchanged) ----
    src/packet_parser.cpp
    src/connection_tracker.cpp
    src/sni_extractor.cpp
    src/load_balancer.cpp
    src/fast_path.cpp
    src/rule_manager.cpp
    src/types.cpp
    # NOTE: pcap_reader.cpp and main_dpi.cpp are intentionally EXCLUDED
    #       — replaced by live_capture.cpp and main.cpp
)

# ============================================================================
# Executable target
# ============================================================================
add_executable(netshadow ${SOURCES})

# Include paths
target_include_directories(netshadow PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${NPCAP_SDK_DIR}/Include
)

# Link nlohmann/json
target_link_libraries(netshadow PRIVATE nlohmann_json::nlohmann_json)

# ============================================================================
# Windows-specific settings
# ============================================================================
if(WIN32)
    # Npcap libraries — use x64 by default; change to x86 for 32-bit builds
    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        set(NPCAP_LIB_DIR "${NPCAP_SDK_DIR}/Lib/x64")
    else()
        set(NPCAP_LIB_DIR "${NPCAP_SDK_DIR}/Lib")
    endif()

    target_link_libraries(netshadow PRIVATE
        "${NPCAP_LIB_DIR}/wpcap.lib"
        "${NPCAP_LIB_DIR}/Packet.lib"
        ws2_32      # Winsock2
        iphlpapi    # IP helper API (GetAdaptersInfo etc.)
    )

    # Required Npcap compile-time defines
    target_compile_definitions(netshadow PRIVATE
        HAVE_REMOTE          # Enable remote capture features
        WPCAP                # WinPcap/Npcap compatibility
        WIN32_LEAN_AND_MEAN  # Trim windows.h bloat
        NOMINMAX             # Prevent windows.h min/max macros
        _WIN32_WINNT=0x0601  # Target Windows 7+
    )

    # MSVC-specific flags
    if(MSVC)
        target_compile_options(netshadow PRIVATE
            /W3                          # Warning level 3
            /wd4996                      # Suppress deprecated POSIX name warnings
            $<$<CONFIG:Release>:/O2 /GL> # Optimization + whole program opt in Release
        )
        target_link_options(netshadow PRIVATE
            $<$<CONFIG:Release>:/LTCG>   # Link-time code generation in Release
        )
        # Ensure we get a console subsystem entry point
        set_target_properties(netshadow PROPERTIES
            WIN32_EXECUTABLE FALSE
        )
    endif()
endif()

# ============================================================================
# Helpful build info message
# ============================================================================
message(STATUS "NetShadow v1.0 build configuration:")
message(STATUS "  C++ Standard : C++17")
message(STATUS "  Npcap SDK    : ${NPCAP_SDK_DIR}")
message(STATUS "  Build type   : ${CMAKE_BUILD_TYPE}")
