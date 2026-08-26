// Package route implements IP prefix parsing, containment and max-length
// semantics for the RPKI verification service. It is the "路由模块解析前缀"
// business package.
package route

import (
	"net"

	"task259-rpkivalid/internal/model"
)

// Prefix is a parsed CIDR with its address family normalized.
type Prefix struct {
	Raw string
	IP  net.IP
	Len int // prefix length in bits
	v4  bool
}

// ParsePrefix parses a CIDR string such as "10.0.0.0/24" or "2001:db8::/32".
func ParsePrefix(s string) (Prefix, error) {
	ip, ipnet, err := net.ParseCIDR(s)
	if err != nil {
		return Prefix{}, model.ErrMalformedPrefix
	}
	ones, _ := ipnet.Mask.Size()
	v4 := ip.To4() != nil
	return Prefix{Raw: s, IP: ip, Len: ones, v4: v4}, nil
}

// bytes returns the family-normalized byte form (4 bytes for v4, 16 for v6).
func (p Prefix) bytes() []byte {
	if p.v4 {
		return p.IP.To4()
	}
	return p.IP.To16()
}

// Contains reports whether p is a super-prefix (or equal) of q: same family,
// p.Len <= q.Len, and the first p.Len bits are identical.
func (p Prefix) Contains(q Prefix) bool {
	if p.v4 != q.v4 {
		return false
	}
	if p.Len > q.Len {
		return false
	}
	pb := p.bytes()
	qb := q.bytes()
	if len(pb) != len(qb) {
		return false
	}
	full := p.Len / 8
	for i := 0; i < full; i++ {
		if pb[i] != qb[i] {
			return false
		}
	}
	if rem := p.Len % 8; rem > 0 {
		mask := byte(0xFF << uint(8-rem))
		if (pb[full] & mask) != (qb[full] & mask) {
			return false
		}
	}
	return true
}

// ValidateMaxLength checks that a ROA max-length is internally consistent:
// it must be at least the ROA's own prefix length and at most the family's
// maximum (32 for v4, 128 for v6).
func ValidateMaxLength(prefix Prefix, maxLength int) error {
	if maxLength < prefix.Len {
		return model.ErrInvalidMaxLength
	}
	if prefix.v4 && maxLength > 32 {
		return model.ErrInvalidMaxLength
	}
	if !prefix.v4 && maxLength > 128 {
		return model.ErrInvalidMaxLength
	}
	return nil
}
