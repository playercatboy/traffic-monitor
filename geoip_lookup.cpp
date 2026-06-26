#include "geoip_lookup.h"
#include <cstdio>
#include <cstdint>
#include <algorithm>

// Sort by prefix descending — longest prefix matches first
static bool ByPrefixDesc(const CIDREntry& a, const CIDREntry& b) {
    return a.prefix > b.prefix;
}

bool GeoIPLookup::Load(const char* filename) {
    FILE* f = fopen(filename, "rb");
    if (!f) {
        // Silently skip if file doesn't exist
        return false;
    }

    // Read header: 2 x uint32 LE
    BYTE hdr[8];
    if (std::fread(hdr, 1, 8, f) != 8) {
        std::fprintf(stderr, "GeoIP: Failed to read header\n");
        std::fclose(f);
        return false;
    }

    uint32_t n4 = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) |
                  ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
    uint32_t n6 = (uint32_t)hdr[4] | ((uint32_t)hdr[5] << 8) |
                  ((uint32_t)hdr[6] << 16) | ((uint32_t)hdr[7] << 24);

    m_totalCIDRs = n4 + n6;

    // Read IPv4 entries: 4B ip + 1B prefix + 2B country = 7 bytes each
    for (uint32_t i = 0; i < n4; i++) {
        CIDREntry e;
        e.isIPv6 = false;
        std::memset(e.ip, 0, sizeof(e.ip));
        if (std::fread(e.ip, 1, 4, f) != 4) break;
        BYTE prefixByte;
        if (std::fread(&prefixByte, 1, 1, f) != 1) break;
        e.prefix = prefixByte;
        if (std::fread(e.country, 1, 2, f) != 2) break;
        e.country[2] = '\0';

        // Bin by first byte
        m_bins4[e.ip[0]].push_back(e);
    }

    // Read IPv6 entries: 16B ip + 1B prefix + 2B country = 19 bytes each
    m_entries6.reserve(n6);
    for (uint32_t i = 0; i < n6; i++) {
        CIDREntry e;
        e.isIPv6 = true;
        if (std::fread(e.ip, 1, 16, f) != 16) break;
        BYTE prefixByte;
        if (std::fread(&prefixByte, 1, 1, f) != 1) break;
        e.prefix = prefixByte;
        if (std::fread(e.country, 1, 2, f) != 2) break;
        e.country[2] = '\0';

        m_entries6.push_back(e);
    }

    std::fclose(f);

    // Sort each bin by prefix descending
    for (int b = 0; b < 256; b++) {
        std::sort(m_bins4[b].begin(), m_bins4[b].end(), ByPrefixDesc);
    }
    // IPv6 also sorted by prefix descending
    std::sort(m_entries6.begin(), m_entries6.end(), ByPrefixDesc);

    m_loaded = true;
    std::fprintf(stdout, "GeoIP: Loaded %u IPv4 + %u IPv6 CIDRs from %s\n",
                 n4, n6, filename);
    return true;
}

bool GeoIPLookup::MatchCIDR(const BYTE* addr, const CIDREntry& cidr) {
    int fullBytes = cidr.prefix / 8;
    int remBits   = cidr.prefix % 8;

    // Check complete bytes
    for (int i = 0; i < fullBytes; i++) {
        if (addr[i] != cidr.ip[i]) return false;
    }

    // Check remaining bits
    if (remBits > 0) {
        BYTE mask = (BYTE)(0xFF << (8 - remBits));
        if ((addr[fullBytes] & mask) != (cidr.ip[fullBytes] & mask)) {
            return false;
        }
    }

    return true;
}

const char* GeoIPLookup::Lookup(const BYTE* addr, bool isIPv6) const {
    if (!m_loaded) return "--";

    if (isIPv6) {
        for (const auto& e : m_entries6) {
            if (MatchCIDR(addr, e)) {
                return e.country;
            }
        }
    } else {
        int bin = addr[0];
        for (const auto& e : m_bins4[bin]) {
            if (MatchCIDR(addr, e)) {
                return e.country;
            }
        }
    }

    return "--";
}
