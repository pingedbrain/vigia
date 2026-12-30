package main

import (
	"strings"
	"testing"
)

func TestParseTables(t *testing.T) {
	got, err := ParseTables("cloudtrail=floe.cloudtrail, dns=floe_dns.dns")
	if err != nil || len(got) != 2 || got["dns"] != "floe_dns.dns" {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"", "syslog=a.b", "dns", "dns=dns", `dns=a.b" x`, "dns=a.b.c"} {
		if _, err := ParseTables(bad); err == nil {
			t.Errorf("%q is not valid", bad)
		}
	}
}

func TestChoose(t *testing.T) {
	builtin := []Rule{{ID: "b", Title: "theirs"}, {ID: "a"}}
	got, err := Choose(builtin, []Rule{{ID: "b", Title: "mine"}, {ID: "c"}}, []string{"a"})
	if err != nil || len(got) != 2 || got[0].Title != "mine" || got[1].ID != "c" {
		t.Fatal(got, err)
	}
	if _, err := Choose(builtin, nil, []string{"typo"}); err == nil {
		t.Fatal("a disabled rule that does not exist is a mistake")
	}
}

func TestMessage(t *testing.T) {
	rule := Rule{ID: "r", Title: strings.Repeat("ñ", 120), Severity: "high", Runbook: "Look."}
	var all []Finding
	for range 12 {
		all = append(all, Finding{Row: Row{"arn": "x", "long": strings.Repeat("é", 600)}})
	}
	subject, body := Message(rule, all)
	if len(subject) > 100 || strings.Contains(subject, "ñ") {
		t.Fatal(subject)
	}
	for _, want := range []string{"New findings: 12", "And 2 more", "What to do: Look.", "  arn: x"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q in the message", want)
		}
	}
	if len(body) > 200_000 {
		t.Error("SNS takes 256 KB")
	}
}

func TestDaysBetween(t *testing.T) {
	got, err := daysBetween("2026-12-31", "2027-01-01")
	if err != nil || strings.Join(got, " ") != "2026-12-31 2027-01-01" {
		t.Fatal(got, err)
	}
	if _, err := daysBetween("2027-01-02", "2027-01-01"); err == nil {
		t.Fatal("backwards")
	}
}
