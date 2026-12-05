package ipreputation

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

const (
	bucketCount = 1 << 12
	maxFeedSize = 8 << 20
)

type ipRange struct {
	first, last netip.Addr
}

type span struct {
	first, end int
}

type rangeIndex struct {
	ranges  []ipRange
	buckets [bucketCount]span
}

type snapshot struct {
	v4, v6 rangeIndex
}

func (s *snapshot) read(r io.Reader) error {
	body := io.LimitedReader{R: r, N: maxFeedSize + 1}
	scanner := bufio.NewScanner(&body)
	line, entries := 0, 0
	for scanner.Scan() {
		line++
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			ip, err := netip.ParseAddr(text)
			if err != nil || ip.Zone() != "" {
				return fmt.Errorf("line %d is not an IP address or CIDR", line)
			}
			prefix = netip.PrefixFrom(ip, ip.BitLen())
		}
		prefix = prefix.Masked()
		if prefix.Addr().Is4In6() {
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		first := prefix.Addr()
		last := lastAddr(prefix)
		index := s.family(first)
		index.ranges = append(index.ranges, ipRange{first: first, last: last})
		entries++
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if body.N == 0 {
		return fmt.Errorf("feed exceeds %d bytes", maxFeedSize)
	}
	if entries == 0 {
		return fmt.Errorf("feed is empty")
	}
	return nil
}

func lastAddr(prefix netip.Prefix) netip.Addr {
	first := prefix.Addr()
	end := first.As16()
	bits := prefix.Bits() + 128 - first.BitLen()
	for i := bits / 8; i < len(end); i++ {
		end[i] |= 0xff >> max(0, bits-i*8)
	}
	last := netip.AddrFrom16(end)
	if first.Is4() {
		return last.Unmap()
	}
	return last
}

func (s *snapshot) family(ip netip.Addr) *rangeIndex {
	if ip.Is4() {
		return &s.v4
	}
	return &s.v6
}

func bucket(ip netip.Addr) int {
	if ip.Is4() {
		addr := ip.As4()
		return int(addr[0])<<4 | int(addr[1])>>4
	}
	addr := ip.As16()
	return int(addr[0])<<4 | int(addr[1])>>4
}

func (s *snapshot) build() {
	s.v4.build()
	s.v6.build()
}

func (index *rangeIndex) build() {
	slices.SortFunc(index.ranges, func(a, b ipRange) int { return a.first.Compare(b.first) })
	merged := index.ranges[:0]
	for _, r := range index.ranges {
		if len(merged) > 0 {
			last := &merged[len(merged)-1]
			if !last.last.Less(r.first) || last.last.Next() == r.first {
				if last.last.Less(r.last) {
					last.last = r.last
				}
				continue
			}
		}
		merged = append(merged, r)
	}
	index.ranges = merged
	for i, r := range merged {
		for b, last := bucket(r.first), bucket(r.last); b <= last; b++ {
			span := &index.buckets[b]
			if span.end == 0 {
				span.first = i
			}
			span.end = i + 1
		}
	}
}

func (s *snapshot) contains(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap().WithZone("")
	index := s.family(ip)
	span := index.buckets[bucket(ip)]
	ranges := index.ranges[span.first:span.end]
	i := sort.Search(len(ranges), func(i int) bool { return !ranges[i].last.Less(ip) })
	return i < len(ranges) && !ip.Less(ranges[i].first)
}
