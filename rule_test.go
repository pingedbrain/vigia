package main

import (
	"strings"
	"testing"
)

func TestBuiltinRulesAreValid(t *testing.T) {
	rules, err := LoadRules(builtin, "rules")
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 50 {
		t.Fatalf("%d rules", len(rules))
	}
	for _, r := range rules {
		if r.Runbook == "" {
			t.Errorf("%s has no runbook", r.ID)
		}
		if !r.IsCondition() && !strings.Contains(r.SQL, "FROM "+r.Source) {
			t.Errorf("%s does not read its source", r.ID)
		}
	}
}

func TestARuleSaysWhatIsWrong(t *testing.T) {
	head := "-- title: T\n-- severity: high\n-- tactic: impact\n-- source: dns\n"
	if _, err := ParseRule("ok", head+"-- key: a, b\nSELECT 1;\n"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{
		{"Bad Name", head + "SELECT 1", "its name"},
		{"r", "SELECT 1", "no title"},
		{"r", strings.Replace(head, "high", "urgent", 1) + "SELECT 1", "severity must be"},
		{"r", strings.Replace(head, "dns", "syslog", 1) + "SELECT 1", "source must be"},
		{"r", strings.Replace(head, "impact", "luck", 1) + "SELECT 1", "tactic must be"},
		{"r", head, "no query"},
		{"r", head + "WHERE rcode = 'NXDOMAIN'", "only rules over cloudtrail"},
		{"r", head + "-- only: sometimes\nSELECT 1", "only can be"},
		{"r", head + "-- sevrity: low\nSELECT 1", `unknown header "sevrity"`},
	} {
		if _, err := ParseRule(c[0], c[1]); err == nil || !strings.Contains(err.Error(), c[2]) {
			t.Errorf("%q: got %v", c[2], err)
		}
	}
}

func TestQueryLimitsTheDays(t *testing.T) {
	r := Rule{Source: "dns", SQL: "WITH x AS (SELECT * FROM dns) SELECT 1 FROM x -- end"}
	got, err := r.Query("db.dns", []string{"2026-12-28", "2026-12-30", "2026-12-31"})
	if err != nil {
		t.Fatal(err)
	}
	want := "WITH dns AS (SELECT * FROM db.dns WHERE ((event_time >= timestamp '2026-12-28 00:00:00' AND event_time < timestamp '2026-12-29 00:00:00')" +
		" OR (event_time >= timestamp '2026-12-30 00:00:00' AND event_time < timestamp '2027-01-01 00:00:00')))\nSELECT * FROM (\n" + r.SQL + "\n)"
	if got != want {
		t.Fatal(got)
	}
	for _, bad := range [][]string{{"'; DROP"}, {}} {
		if _, err := r.Query("db.dns", bad); err == nil {
			t.Fatal(bad)
		}
	}
}

func TestOnlyKeysAndAddressesReachAQuery(t *testing.T) {
	days := []string{"2026-12-30"}
	got, err := IssuedQuery("t", days, []string{"ASIA1111111111111111", "x' OR 1=1 --"})
	if err != nil || strings.Contains(got, "1=1") || !strings.Contains(got, "('ASIA1111111111111111')") {
		t.Fatal(got, err)
	}
	if got, _ := IssuedQuery("t", days, []string{"nothing"}); got != "" {
		t.Fatal(got)
	}
	got, err = AroundQuery("t", days, []string{"') OR true"}, []string{"192.0.2.1", "a.amazonaws.com' OR true"})
	if err != nil || strings.Contains(got, "true") || !strings.Contains(got, "('192.0.2.1')") {
		t.Fatal(got, err)
	}
}

func TestRowID(t *testing.T) {
	id := func(r Rule, row Row) string {
		t.Helper()
		id, err := r.rowID(row)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	all, one := Rule{ID: "r"}, Rule{ID: "r", Key: []string{"a"}}
	if id(all, Row{"a": "1", "b": "2", "count": "3"}) != id(all, Row{"b": "2", "a": "1", "count": "9"}) {
		t.Error("the count is not part of the id")
	}
	if id(all, Row{"a": "1", "b": "2"}) == id(all, Row{"a": "1", "b": "3"}) {
		t.Error("another row is another signal")
	}
	if id(one, Row{"a": "1", "b": "2"}) != id(one, Row{"a": "1", "b": "3"}) {
		t.Error("only the key columns count")
	}
	if _, err := one.rowID(Row{"b": "2"}); err == nil {
		t.Error("a row without its key")
	}
}

func TestPublicIP(t *testing.T) {
	for in, want := range map[string]string{"203.0.113.7": "203.0.113.7", "10.1.2.3": "", "ec2.amazonaws.com": "", "": "",
		"2001:db8:1:2:3::4": "2001:db8:1:2::/64", "fd00::1": ""} {
		if got := publicIP(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}
