package route

import "testing"

func TestParseAndContain(t *testing.T) {
	p, err := ParsePrefix("10.0.0.0/16")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.Len != 16 || !p.v4 {
		t.Fatalf("bad parse: len=%d v4=%v", p.Len, p.v4)
	}
	child, err := ParsePrefix("10.0.0.0/24")
	if err != nil {
		t.Fatalf("parse child: %v", err)
	}
	if !p.Contains(child) {
		t.Fatalf("/16 should contain /24")
	}
	sibling, _ := ParsePrefix("10.1.0.0/24")
	if p.Contains(sibling) {
		t.Fatalf("/16 must not contain 10.1.0.0/24")
	}
	parent, _ := ParsePrefix("10.0.0.0/8")
	if !parent.Contains(child) {
		t.Fatalf("/8 should contain /24")
	}
	// IPv6
	v6a, _ := ParsePrefix("2001:db8::/32")
	v6b, _ := ParsePrefix("2001:db8:0:1::/48")
	if !v6a.Contains(v6b) {
		t.Fatalf("v6 /32 should contain /48")
	}
	// family mismatch
	v4, _ := ParsePrefix("10.0.0.0/8")
	if v4.Contains(v6a) {
		t.Fatalf("v4 must not contain v6")
	}
}

func TestValidateMaxLength(t *testing.T) {
	p, _ := ParsePrefix("10.0.0.0/16")
	if err := ValidateMaxLength(p, 20); err != nil {
		t.Fatalf("20 >= 16 should be valid: %v", err)
	}
	if err := ValidateMaxLength(p, 15); err == nil {
		t.Fatalf("15 < 16 should be invalid")
	}
	if err := ValidateMaxLength(p, 33); err == nil {
		t.Fatalf("33 > 32 should be invalid")
	}
}
