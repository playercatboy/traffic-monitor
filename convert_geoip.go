//go:build ignore
// standalone converter: geoip.dat (protobuf) → geoip.bin (simple binary)
//
// Usage: go run convert_geoip.go <geoip.dat> <geoip.bin>
//
// This file has zero external dependencies — it implements a minimal
// protobuf wire-format parser for the v2ray/geoip schema.

package main

import (
	"encoding/binary"
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintf(os.Stderr, "Usage: go run convert_geoip.go <geoip.dat> <geoip.bin>\n")
		os.Exit(1)
	}
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "read: %v\n", err)
		os.Exit(1)
	}

	entries := parseGeoIPList(data)

	out, err := os.Create(os.Args[2])
	if err != nil {
		fmt.Fprintf(os.Stderr, "create: %v\n", err)
		os.Exit(1)
	}
	defer out.Close()

	// Separate IPv4 / IPv6
	type cidrRec struct {
		ip      []byte
		prefix  uint32
		country string
	}
	var v4, v6 []cidrRec
	for _, e := range entries {
		for _, c := range e.cidrs {
			switch len(c.ip) {
			case 4:
				v4 = append(v4, cidrRec{c.ip, c.prefix, e.cc})
			case 16:
				v6 = append(v6, cidrRec{c.ip, c.prefix, e.cc})
			}
		}
	}

	// Header: 2 × uint32 LE
	var hdr [8]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(v4)))
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(v6)))
	out.Write(hdr[:])

	for _, r := range v4 {
		out.Write(r.ip)                // 4 bytes
		out.Write([]byte{byte(r.prefix)})
		out.Write([]byte(r.country[:2]))
	}
	for _, r := range v6 {
		out.Write(r.ip)                // 16 bytes
		out.Write([]byte{byte(r.prefix)})
		out.Write([]byte(r.country[:2]))
	}

	fmt.Printf("Converted: %d IPv4 + %d IPv6 CIDRs → %s\n",
		len(v4), len(v6), os.Args[2])
}

// ---- minimal protobuf parser ------------------------------------------------

type geoipEntry struct {
	cc    string   // "US", "CN", ...
	cidrs []cidrEntry
}
type cidrEntry struct {
	ip     []byte // 4 or 16
	prefix uint32
}

func parseGeoIPList(buf []byte) []geoipEntry {
	var out []geoipEntry
	iter := &pbIter{buf: buf}
	for !iter.done() {
		tag, wire := iter.readTag()
		if tag == 1 && wire == 2 {
			body := iter.readLengthDelimited()
			out = append(out, parseGeoIP(body))
		} else {
			iter.skip(tag, wire)
		}
	}
	return out
}

func parseGeoIP(buf []byte) geoipEntry {
	e := geoipEntry{}
	iter := &pbIter{buf: buf}
	for !iter.done() {
		tag, wire := iter.readTag()
		switch {
		case tag == 1 && wire == 2:
			e.cc = string(iter.readLengthDelimited())
		case tag == 2 && wire == 2:
			body := iter.readLengthDelimited()
			e.cidrs = append(e.cidrs, parseCIDR(body))
		default:
			iter.skip(tag, wire)
		}
	}
	return e
}

func parseCIDR(buf []byte) cidrEntry {
	c := cidrEntry{}
	iter := &pbIter{buf: buf}
	for !iter.done() {
		tag, wire := iter.readTag()
		switch {
		case tag == 1 && wire == 2:
			c.ip = iter.readLengthDelimited()
		case tag == 2 && wire == 0:
			c.prefix = iter.readVarint()
		default:
			iter.skip(tag, wire)
		}
	}
	return c
}

// ---- protobuf wire-format iterator -----------------------------------------

type pbIter struct {
	buf []byte
	pos int
}

func (p *pbIter) done() bool { return p.pos >= len(p.buf) }

func (p *pbIter) readTag() (fieldNum uint32, wireType uint32) {
	v := p.readVarint()
	return v >> 3, v & 0x7
}

func (p *pbIter) readVarint() uint32 {
	var v uint32
	var s uint
	for {
		if p.pos >= len(p.buf) {
			return 0
		}
		b := p.buf[p.pos]
		p.pos++
		v |= uint32(b&0x7F) << s
		if b < 0x80 {
			return v
		}
		s += 7
	}
}

func (p *pbIter) readLengthDelimited() []byte {
	n := int(p.readVarint())
	if p.pos+n > len(p.buf) {
		return nil
	}
	data := p.buf[p.pos : p.pos+n]
	p.pos += n
	return data
}

func (p *pbIter) skip(tag, wire uint32) {
	switch wire {
	case 0:
		p.readVarint()
	case 2:
		n := int(p.readVarint())
		if p.pos+n <= len(p.buf) {
			p.pos += n
		}
	case 1: // 64-bit
		p.pos += 8
	case 5: // 32-bit
		p.pos += 4
	}
}
