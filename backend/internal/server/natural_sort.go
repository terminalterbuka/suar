package server

import (
	"cmp"
	"strings"
	"unicode"
)

// NaturalSortExpr returns a PostgreSQL ORDER BY expression that pads every
// contiguous run of ASCII digits in LOWER(col) to 20 characters so IPv4
// addresses and numbered hostnames sort naturally (e.g. 10.8.50.2 < 10.8.50.16,
// web-2 < web-10) without requiring a database migration.
func NaturalSortExpr(col string) string {
	return `regexp_replace(regexp_replace(LOWER(` + col + `), '([0-9]+)', '00000000000000000000\1', 'g'), '0*([0-9]{20,})', '\1', 'g')`
}

// CompareNatural compares two strings case-insensitively with natural numeric
// ordering (e.g. "web-2" < "web-10", "10.8.50.2" < "10.8.50.16").
func CompareNatural(a, b string) int {
	al := strings.ToLower(a)
	bl := strings.ToLower(b)
	ia, ib := 0, 0
	for ia < len(al) && ib < len(bl) {
		da := unicode.IsDigit(rune(al[ia]))
		db := unicode.IsDigit(rune(bl[ib]))
		if da && db {
			// Skip leading zeros for numeric value comparison.
			sa, sb := ia, ib
			for sa < len(al) && al[sa] == '0' {
				sa++
			}
			for sb < len(bl) && bl[sb] == '0' {
				sb++
			}
			ea, eb := sa, sb
			for ea < len(al) && unicode.IsDigit(rune(al[ea])) {
				ea++
			}
			for eb < len(bl) && unicode.IsDigit(rune(bl[eb])) {
				eb++
			}
			if c := cmp.Compare(ea-sa, eb-sb); c != 0 {
				return c
			}
			if c := strings.Compare(al[sa:ea], bl[sb:eb]); c != 0 {
				return c
			}
			// Preserve deterministic order if digit runs differ only in leading zeros.
			if c := cmp.Compare(ea-ia, eb-ib); c != 0 {
				return c
			}
			ia, ib = ea, eb
			continue
		}
		if al[ia] != bl[ib] {
			return cmp.Compare(al[ia], bl[ib])
		}
		ia++
		ib++
	}
	if c := cmp.Compare(len(al), len(bl)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}
