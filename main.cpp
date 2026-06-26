#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <tcpestats.h>
#include <tcpmib.h>
#include <windows.h>
#include <tlhelp32.h>
#include <iostream>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <iomanip>
#include <cstring>
#include <cstdio>
#include <algorithm>
#include "geoip_lookup.h"

// ============================================================================
// Data Structures
// ============================================================================

/// @brief Generic connection key, supports IPv4 and IPv6
struct ConnKey {
    bool isIPv6;
    BYTE localAddr[16];     // IPv4: network byte order in first 4 bytes, rest zeroed
    DWORD localPort;        // network byte order
    BYTE remoteAddr[16];
    DWORD remotePort;       // network byte order

    bool operator<(const ConnKey& o) const {
        if (isIPv6 != o.isIPv6) return isIPv6 < o.isIPv6;
        int addrLen = isIPv6 ? 16 : 4;
        int cmp = memcmp(localAddr, o.localAddr, addrLen);
        if (cmp != 0) return cmp < 0;
        if (localPort != o.localPort) return localPort < o.localPort;
        cmp = memcmp(remoteAddr, o.remoteAddr, addrLen);
        if (cmp != 0) return cmp < 0;
        return remotePort < o.remotePort;
    }
};

/// @brief Per-connection traffic statistics
struct ConnState {
    ULONG64 lastIn = 0;     // last sample cumulative bytes (for delta calculation)
    ULONG64 lastOut = 0;
    ULONG64 totalIn = 0;
    ULONG64 totalOut = 0;
    ULONG64 speedIn = 0;
    ULONG64 speedOut = 0;
    bool isActive = true;   // whether this connection is still active this tick
};

// ============================================================================
// Formatting Functions
// ============================================================================

std::string FormatBytes(ULONG64 bytes) {
    char buf[64];
    if (bytes < 1024) {
        snprintf(buf, sizeof(buf), "%llu B", bytes);
    } else if (bytes < 1024 * 1024) {
        snprintf(buf, sizeof(buf), "%.2f KB", bytes / 1024.0);
    } else if (bytes < 1024ULL * 1024ULL * 1024ULL) {
        snprintf(buf, sizeof(buf), "%.2f MB", bytes / (1024.0 * 1024.0));
    } else {
        snprintf(buf, sizeof(buf), "%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0));
    }
    return std::string(buf);
}

/// @brief Format raw address bytes to human-readable string
/// @param addr Address bytes (IPv4: first 4 bytes network order; IPv6: 16 bytes)
std::string FormatAddr(const BYTE* addr, bool isIPv6) {
    char buf[64];
    if (isIPv6) {
        // Use inet_ntop for IPv6 formatting
        inet_ntop(AF_INET6, addr, buf, sizeof(buf));
    } else {
        // IPv4 dotted decimal (network byte order, output per-byte)
        snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                 addr[0], addr[1], addr[2], addr[3]);
    }
    return std::string(buf);
}

/// @brief Format address:port (port converted from network byte order)
std::string FormatAddrPort(const BYTE* addr, bool isIPv6, DWORD portNetOrder) {
    std::string addrStr = FormatAddr(addr, isIPv6);
    char buf[96];
    // Port is in network byte order in TCP table, convert to host byte order
    snprintf(buf, sizeof(buf), "%s:%u", addrStr.c_str(), ntohs((u_short)portNetOrder));
    return std::string(buf);
}

// ============================================================================
// Process Enumeration
// ============================================================================

std::vector<DWORD> GetPidsByName(const std::string& processName) {
    std::vector<DWORD> pids;
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) return pids;

    PROCESSENTRY32 pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(hSnapshot, &pe32)) {
        do {
            std::string exeFile = pe32.szExeFile;
            if (stricmp(exeFile.c_str(), processName.c_str()) == 0) {
                pids.push_back(pe32.th32ProcessID);
            }
        } while (Process32Next(hSnapshot, &pe32));
    }
    CloseHandle(hSnapshot);
    return pids;
}

// ============================================================================
// UAC Elevation
// ============================================================================

bool IsElevated() {
    BOOL fRet = FALSE;
    HANDLE hToken = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION Elevation;
        DWORD cbSize = sizeof(TOKEN_ELEVATION);
        if (GetTokenInformation(hToken, TokenElevation, &Elevation, sizeof(Elevation), &cbSize)) {
            fRet = Elevation.TokenIsElevated;
        }
    }
    if (hToken) {
        CloseHandle(hToken);
    }
    return fRet;
}

void RelaunchElevated(int argc, char* argv[]) {
    char szPath[MAX_PATH];
    if (GetModuleFileNameA(NULL, szPath, MAX_PATH)) {
        std::string args;
        for (int i = 1; i < argc; ++i) {
            args += "\"";
            args += argv[i];
            args += "\" ";
        }

        SHELLEXECUTEINFOA sei = { sizeof(sei) };
        sei.lpVerb = "runas";
        sei.lpFile = szPath;
        sei.lpParameters = args.c_str();
        sei.hwnd = NULL;
        sei.nShow = SW_NORMAL;

        if (!ShellExecuteExA(&sei)) {
            DWORD dwError = GetLastError();
            if (dwError == ERROR_CANCELLED) {
                std::cerr << "Administrator privileges are required to run this tool." << std::endl;
                std::cerr << "User refused the elevation request." << std::endl;
            } else {
                std::cerr << "Failed to elevate process. Error: " << dwError << std::endl;
            }
        }
    }
}

// ============================================================================
// Ctrl-C Handler
// ============================================================================

bool running = true;
BOOL WINAPI CtrlHandler(DWORD fdwCtrlType) {
    if (fdwCtrlType == CTRL_C_EVENT) {
        running = false;
        return TRUE;
    }
    return FALSE;
}

// ============================================================================
/// @brief Build ConnKey from IPv4 MIB_TCPROW_OWNER_PID
ConnKey MakeConnKeyV4(const MIB_TCPROW_OWNER_PID& row) {
    ConnKey key;
    key.isIPv6 = false;
    memset(key.localAddr, 0, sizeof(key.localAddr));
    memcpy(key.localAddr, &row.dwLocalAddr, 4);     // DWORD network order → first 4 bytes
    key.localPort = row.dwLocalPort;
    memset(key.remoteAddr, 0, sizeof(key.remoteAddr));
    memcpy(key.remoteAddr, &row.dwRemoteAddr, 4);
    key.remotePort = row.dwRemotePort;
    return key;
}

/// @brief Build ConnKey from IPv6 MIB_TCP6ROW_OWNER_PID
ConnKey MakeConnKeyV6(const MIB_TCP6ROW_OWNER_PID& row) {
    ConnKey key;
    key.isIPv6 = true;
    memcpy(key.localAddr, row.ucLocalAddr, 16);
    key.localPort = row.dwLocalPort;
    memcpy(key.remoteAddr, row.ucRemoteAddr, 16);
    key.remotePort = row.dwRemotePort;
    return key;
}

// ============================================================================
/// @brief Process a single IPv4 connection: query ESTATS and update stats
/// @return true if traffic data was successfully retrieved
bool ProcessConnectionV4(const MIB_TCPROW_OWNER_PID& row, ConnState& state) {
    TCP_ESTATS_DATA_RW_v0 rw;
    rw.EnableCollection = TRUE;
    ULONG status = SetPerTcpConnectionEStats(
        (PMIB_TCPROW)&row, TcpConnectionEstatsData,
        (PUCHAR)&rw, 0, sizeof(rw), 0);

    if (status != ERROR_SUCCESS && status != ERROR_INVALID_PARAMETER) {
        // ERROR_INVALID_PARAMETER means collection already enabled, continue anyway
        return false;
    }

    TCP_ESTATS_DATA_ROD_v0 rod = {0};
    status = GetPerTcpConnectionEStats(
        (PMIB_TCPROW)&row, TcpConnectionEstatsData,
        (PUCHAR)&rw, 0, sizeof(rw),
        NULL, 0, 0,
        (PUCHAR)&rod, 0, sizeof(rod));

    if (status != ERROR_SUCCESS) return false;

    ULONG64 currentIn = rod.DataBytesIn;
    ULONG64 currentOut = rod.DataBytesOut;

    if (!state.isActive) {
        // Previously closed connection reconnected: reset baseline
        state.lastIn = currentIn;
        state.lastOut = currentOut;
        state.isActive = true;
        return true;
    }

    ULONG64 deltaIn = (currentIn >= state.lastIn)
        ? (currentIn - state.lastIn)
        : currentIn;  // counter wraparound fallback
    ULONG64 deltaOut = (currentOut >= state.lastOut)
        ? (currentOut - state.lastOut)
        : currentOut;

    state.totalIn += deltaIn;
    state.totalOut += deltaOut;
    state.speedIn = deltaIn;
    state.speedOut = deltaOut;
    state.lastIn = currentIn;
    state.lastOut = currentOut;

    return true;
}

/// @brief Process a single IPv6 connection: query ESTATS and update stats
bool ProcessConnectionV6(const MIB_TCP6ROW_OWNER_PID& row, ConnState& state) {
    TCP_ESTATS_DATA_RW_v0 rw;
    rw.EnableCollection = TRUE;
    // Use IPv6-specific API: SetPerTcp6ConnectionEStats
    ULONG status = SetPerTcp6ConnectionEStats(
        (PMIB_TCP6ROW)&row, TcpConnectionEstatsData,
        (PUCHAR)&rw, 0, sizeof(rw), 0);

    if (status != ERROR_SUCCESS && status != ERROR_INVALID_PARAMETER) {
        return false;
    }

    TCP_ESTATS_DATA_ROD_v0 rod = {0};
    status = GetPerTcp6ConnectionEStats(
        (PMIB_TCP6ROW)&row, TcpConnectionEstatsData,
        (PUCHAR)&rw, 0, sizeof(rw),
        NULL, 0, 0,
        (PUCHAR)&rod, 0, sizeof(rod));

    if (status != ERROR_SUCCESS) return false;

    ULONG64 currentIn = rod.DataBytesIn;
    ULONG64 currentOut = rod.DataBytesOut;

    if (!state.isActive) {
        state.lastIn = currentIn;
        state.lastOut = currentOut;
        state.isActive = true;
        return true;
    }

    ULONG64 deltaIn = (currentIn >= state.lastIn)
        ? (currentIn - state.lastIn)
        : currentIn;
    ULONG64 deltaOut = (currentOut >= state.lastOut)
        ? (currentOut - state.lastOut)
        : currentOut;

    state.totalIn += deltaIn;
    state.totalOut += deltaOut;
    state.speedIn = deltaIn;
    state.speedOut = deltaOut;
    state.lastIn = currentIn;
    state.lastOut = currentOut;

    return true;
}

// ============================================================================
// Main
// ============================================================================

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <process_name> [process_name ...]" << std::endl;
        std::cerr << "Example: " << argv[0] << " my.exe chrome.exe" << std::endl;
        return 1;
    }

    if (!IsElevated()) {
        std::cout << "Requesting Administrator privileges..." << std::endl;
        RelaunchElevated(argc, argv);
        return 0;
    }

    // Build target process name list, auto-append .exe
    std::vector<std::string> targetNames;
    for (int i = 1; i < argc; i++) {
        std::string name = argv[i];
        if (name.length() < 4 ||
            stricmp(name.c_str() + name.length() - 4, ".exe") != 0) {
            name += ".exe";
        }
        targetNames.push_back(name);
    }

    SetConsoleCtrlHandler(CtrlHandler, TRUE);

    // Build display string for process names
    std::string targetList;
    for (size_t i = 0; i < targetNames.size(); i++) {
        if (i > 0) targetList += ", ";
        targetList += targetNames[i];
    }
    std::cout << "Monitoring network traffic for: " << targetList << std::endl;

    // Load GeoIP database
    GeoIPLookup geoLookup;
    geoLookup.Load("geoip.bin");

    std::cout << "Press Ctrl-C to stop." << std::endl;
    std::cout << std::endl;

    // Enable ANSI escape sequences (virtual terminal processing)
    HANDLE hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD consoleMode = 0;
    if (GetConsoleMode(hConsole, &consoleMode)) {
        SetConsoleMode(hConsole, consoleMode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    }

    // ANSI color constants
    const char* CLR_RESET  = "\033[0m";
    const char* CLR_BOLD   = "\033[1m";
    const char* CLR_GREEN  = "\033[32m";
    const char* CLR_RED    = "\033[31m";

    // Global connection stats: map<PID, map<ConnKey, ConnState>>
    std::map<DWORD, std::map<ConnKey, ConnState>> allConnections;

    bool adminChecked = false;

    CONSOLE_SCREEN_BUFFER_INFO csbi;
    GetConsoleScreenBufferInfo(hConsole, &csbi);
    COORD startPos = csbi.dwCursorPosition;

    // Cached line count to clear previous output region
    size_t lastPrintedLines = 0;

    // PID → process name mapping
    std::map<DWORD, std::string> pidToName;

    while (running) {
        // 1. Enumerate PIDs for all target processes
        std::set<DWORD> activePids;
        for (const auto& name : targetNames) {
            auto pids = GetPidsByName(name);
            for (DWORD pid : pids) {
                activePids.insert(pid);
                pidToName[pid] = name;
            }
        }

        // 2. Initialize connection map for new PIDs
        for (DWORD pid : activePids) {
            if (allConnections.find(pid) == allConnections.end()) {
                allConnections[pid] = std::map<ConnKey, ConnState>();
            }
        }

        // 3. Reset all connections' active status and speed
        for (auto& pidKv : allConnections) {
            for (auto& connKv : pidKv.second) {
                connKv.second.isActive = false;
                connKv.second.speedIn = 0;
                connKv.second.speedOut = 0;
            }
        }

        // 4. Query IPv4 TCP table
        {
            ULONG size = 0;
            GetExtendedTcpTable(NULL, &size, FALSE, AF_INET,
                                TCP_TABLE_OWNER_PID_ALL, 0);
            PMIB_TCPTABLE_OWNER_PID pTcp4 =
                (PMIB_TCPTABLE_OWNER_PID)malloc(size);

            if (pTcp4 &&
                GetExtendedTcpTable(pTcp4, &size, FALSE, AF_INET,
                                   TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {

                for (DWORD i = 0; i < pTcp4->dwNumEntries; i++) {
                    const MIB_TCPROW_OWNER_PID& row = pTcp4->table[i];
                    DWORD pid = row.dwOwningPid;

                    if (activePids.find(pid) == activePids.end()) continue;

                    ConnKey key = MakeConnKeyV4(row);
                    ConnState& state = allConnections[pid][key];

                    // Mark active on first sight
                    state.isActive = true;

                    bool ok = ProcessConnectionV4(row, state);

                    // Permission check (first time only)
                    if (!adminChecked) {
                        TCP_ESTATS_DATA_RW_v0 rw;
                        rw.EnableCollection = TRUE;
                        ULONG st = SetPerTcpConnectionEStats(
                            (PMIB_TCPROW)&row, TcpConnectionEstatsData,
                            (PUCHAR)&rw, 0, sizeof(rw), 0);
                        if (st == ERROR_ACCESS_DENIED) {
                            std::cerr << "ERROR: Administrator privileges are "
                                         "required to monitor network traffic."
                                      << std::endl;
                            std::cerr << "Please restart your terminal as "
                                         "Administrator."
                                      << std::endl;
                            free(pTcp4);
                            return 1;
                        }
                        adminChecked = true;
                    }
                    (void)ok; // continue even if ESTATS fails
                }
            }
            if (pTcp4) free(pTcp4);
        }

        // 5. Query IPv6 TCP table
        {
            ULONG size = 0;
            GetExtendedTcpTable(NULL, &size, FALSE, AF_INET6,
                                TCP_TABLE_OWNER_PID_ALL, 0);
            PMIB_TCP6TABLE_OWNER_PID pTcp6 =
                (PMIB_TCP6TABLE_OWNER_PID)malloc(size);

            if (pTcp6 &&
                GetExtendedTcpTable(pTcp6, &size, FALSE, AF_INET6,
                                   TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {

                for (DWORD i = 0; i < pTcp6->dwNumEntries; i++) {
                    const MIB_TCP6ROW_OWNER_PID& row = pTcp6->table[i];
                    DWORD pid = row.dwOwningPid;

                    if (activePids.find(pid) == activePids.end()) continue;

                    ConnKey key = MakeConnKeyV6(row);
                    ConnState& state = allConnections[pid][key];
                    state.isActive = true;

                    ProcessConnectionV6(row, state);
                }
            }
            if (pTcp6) free(pTcp6);
        }

        // 6. Display output
        SetConsoleCursorPosition(hConsole, startPos);

        // ---- Header ----
        std::cout << std::left
                  << std::setw(46) << "Remote Address"
                  << std::setw(5)  << "Geo"
                  << std::setw(14) << "DL Speed"
                  << std::setw(14) << "UL Speed"
                  << std::setw(16) << "Total DL"
                  << std::setw(16) << "Total UL"
                  << std::endl;
        std::cout << std::string(111, '-') << std::endl;

        size_t linesPrinted = 2; // header + separator
        bool hasData = false;
        bool firstProcess = true;

        for (DWORD pid : activePids) {
            hasData = true;
            auto& connMap = allConnections[pid];

            // Compute aggregate stats for this PID
            ULONG64 pidTotalIn = 0, pidTotalOut = 0;
            ULONG64 pidSpeedIn = 0, pidSpeedOut = 0;
            for (auto& kv : connMap) {
                pidTotalIn += kv.second.totalIn;
                pidTotalOut += kv.second.totalOut;
                pidSpeedIn += kv.second.speedIn;
                pidSpeedOut += kv.second.speedOut;
            }

            // Blank line between processes (skip before first)
            if (!firstProcess) {
                std::cout << std::endl;
                linesPrinted++;
            }
            firstProcess = false;

            // ---- Process row ----
            std::cout << CLR_BOLD
                      << std::left << std::setw(46)
                      << (pidToName[pid] + " (PID: " + std::to_string(pid) + ")")
                      << std::setw(5)  << "--"
                      << std::setw(14) << (FormatBytes(pidSpeedIn) + "/s")
                      << std::setw(14) << (FormatBytes(pidSpeedOut) + "/s")
                      << std::setw(16) << FormatBytes(pidTotalIn)
                      << std::setw(16) << FormatBytes(pidTotalOut)
                      << CLR_RESET << std::endl;
            linesPrinted++;

            // ---- Connection rows, sorted "active first, by remote address" ----
            // Collect into vector for sorting
            std::vector<std::pair<ConnKey, ConnState*>> sortedConns;
            for (auto& kv : connMap) {
                sortedConns.push_back({kv.first, &kv.second});
            }
            std::sort(sortedConns.begin(), sortedConns.end(),
                [](const std::pair<ConnKey, ConnState*>& a,
                   const std::pair<ConnKey, ConnState*>& b) {
                    // Active connections first
                    if (a.second->isActive != b.second->isActive)
                        return a.second->isActive > b.second->isActive;
                    // Then by remote address
                    return a.first < b.first;
                });

            for (auto& entry : sortedConns) {
                const ConnKey& key = entry.first;
                ConnState& st = *entry.second;

                const char* connColor = st.isActive ? CLR_GREEN : CLR_RED;
                std::string addrStr = std::string("     ") + FormatAddrPort(
                    key.remoteAddr, key.isIPv6, key.remotePort)
                    + (st.isActive ? "" : " [CLOSED]");

                // GeoIP lookup
                const char* country = geoLookup.Lookup(key.remoteAddr, key.isIPv6);

                std::cout << connColor
                          << std::left << std::setw(46) << addrStr
                          << std::setw(5)  << country
                          << std::setw(14) << (FormatBytes(st.speedIn) + "/s")
                          << std::setw(14) << (FormatBytes(st.speedOut) + "/s")
                          << std::setw(16) << FormatBytes(st.totalIn)
                          << std::setw(16) << FormatBytes(st.totalOut)
                          << CLR_RESET << std::endl;
                linesPrinted++;
            }
        }

        if (!hasData) {
            std::cout << "Waiting for process(es) " << targetList
                      << " to start..." << std::string(30, ' ') << std::endl;
            linesPrinted++;
        }

        // ---- Clear extra lines from previous frame ----
        if (linesPrinted < lastPrintedLines) {
            for (size_t i = 0; i < lastPrintedLines - linesPrinted; i++) {
                std::cout << std::string(111, ' ') << std::endl;
            }
            // Move cursor back up
            CONSOLE_SCREEN_BUFFER_INFO info;
            GetConsoleScreenBufferInfo(hConsole, &info);
            COORD cur = info.dwCursorPosition;
            cur.Y -= (SHORT)(lastPrintedLines - linesPrinted);
            SetConsoleCursorPosition(hConsole, cur);
        }
        lastPrintedLines = linesPrinted;

        Sleep(1000);
    }

    std::cout << "\nMonitoring stopped." << std::endl;
    return 0;
}
