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
	if len(rules) != 14 {
		t.Fatalf("%d rules", len(rules))
	}
	for _, r := range rules {
		if r.Runbook == "" {
			t.Errorf("%s has no runbook", r.ID)
		}
		if !strings.Contains(r.SQL, "FROM "+r.Source) {
			t.Errorf("%s does not read its source", r.ID)
		}
	}
}

func TestARuleSaysWhatIsWrong(t *testing.T) {
	head := "-- title: T\n-- severity: high\n-- source: dns\n"
	if _, err := ParseRule("ok", head+"-- key: a, b\nSELECT 1;\n"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{
		{"Bad Name", head + "SELECT 1", "its name"},
		{"r", "SELECT 1", "no title"},
		{"r", strings.Replace(head, "high", "urgent", 1) + "SELECT 1", "severity must be"},
		{"r", strings.Replace(head, "dns", "syslog", 1) + "SELECT 1", "source must be"},
		{"r", head, "no query"},
		{"r", head + "-- sevrity: low\nSELECT 1", `unknown header "sevrity"`},
	} {
		if _, err := ParseRule(c[0], c[1]); err == nil || !strings.Contains(err.Error(), c[2]) {
			t.Errorf("%q: got %v", c[2], err)
		}
	}
}

func TestQueryLimitsTheDays(t *testing.T) {
	r := Rule{Source: "dns", SQL: "WITH x AS (SELECT * FROM dns) SELECT 1 FROM x -- end"}
	got, err := r.Query("db.dns", []string{"2026-12-31"})
	if err != nil {
		t.Fatal(err)
	}
	want := "WITH dns AS (SELECT * FROM db.dns WHERE (event_time >= timestamp '2026-12-31 00:00:00' AND event_time < timestamp '2027-01-01 00:00:00'))\nSELECT * FROM (\n" + r.SQL + "\n)"
	if got != want {
		t.Fatal(got)
	}
	if _, err := r.Query("db.dns", []string{"'; DROP"}); err == nil {
		t.Fatal("a day that is not one")
	}
}

func TestFindingID(t *testing.T) {
	id := func(r Rule, row Row) string {
		t.Helper()
		id, err := r.FindingID(row)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	all, one := Rule{ID: "r"}, Rule{ID: "r", Key: []string{"a"}}
	if id(all, Row{"a": "1", "b": "2", "value": "3"}) != id(all, Row{"b": "2", "a": "1", "value": "9"}) {
		t.Error("the value is not part of the id")
	}
	if id(all, Row{"a": "1", "b": "2"}) == id(all, Row{"a": "1", "b": "3"}) {
		t.Error("another row is another finding")
	}
	if id(one, Row{"a": "1", "b": "2"}) != id(one, Row{"a": "1", "b": "3"}) {
		t.Error("only the key columns count")
	}
	if _, err := one.FindingID(Row{"b": "2"}); err == nil {
		t.Error("a finding without its key")
	}
}
