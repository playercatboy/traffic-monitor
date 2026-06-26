#ifndef GEOIP_LOOKUP_H
#define GEOIP_LOOKUP_H

#include <windows.h>
#include <vector>
#include <string>
#include <cstring>

/// @brief A single CIDR entry
struct CIDREntry {
    BYTE ip[16];        // 4 bytes (IPv4) or 16 bytes (IPv6), network byte order
    BYTE prefix;        // subnet mask length (0-128)
    char country[3];    // 2-letter ISO country code, null-terminated
    bool isIPv6;
};

/// @brief GeoIP lookup engine: loads pre-converted geoip.bin, looks up country code by IP
///
/// IPv4: 256 bins by first byte, each bin sorted by prefix descending.
///       Lookup: bin[ip[0]] linear scan, longest prefix match first.
/// IPv6: linear scan over the full CIDR list, longest prefix match first.
class GeoIPLookup {
public:
    GeoIPLookup()  = default;
    ~GeoIPLookup() = default;

    /// @brief Load CIDR data from binary file
    /// @param filename Path to geoip.bin
    /// @return true on success
    bool Load(const char* filename);

    /// @brief Look up country code for an IP address
    /// @param addr IP address bytes (IPv4: 4 bytes network order; IPv6: 16 bytes)
    /// @param isIPv6 Whether this is an IPv6 address
    /// @return 2-letter country code, or "--" if not loaded / not found
    const char* Lookup(const BYTE* addr, bool isIPv6) const;

    /// @brief Whether data has been loaded
    bool IsLoaded() const { return m_loaded; }

    /// @brief Total number of CIDR entries loaded
    size_t GetTotalCIDRs() const { return m_totalCIDRs; }

private:
    // IPv4: 256 bins indexed by first byte
    std::vector<CIDREntry> m_bins4[256];

    // IPv6: global list
    std::vector<CIDREntry> m_entries6;

    bool m_loaded = false;
    size_t m_totalCIDRs = 0;

    /// @brief Check if addr matches cidr: first `prefix` bits equal
    static bool MatchCIDR(const BYTE* addr, const CIDREntry& cidr);
};

#endif // GEOIP_LOOKUP_H
