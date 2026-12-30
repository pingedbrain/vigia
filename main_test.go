package main

import (
	"strings"
	"testing"
	"time"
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

func TestParseMutes(t *testing.T) {
	got, err := ParseMutes("a@arn:aws:iam::1:user/ana@example.com\n*@x")
	if err != nil || len(got) != 2 || got[0].Actor != "arn:aws:iam::1:user/ana@example.com" {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"a", "@x", "a@", "a@[x"} {
		if _, err := ParseMutes(bad); err == nil {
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

// Whoever attacks can choose names and targets: they must not make lines, hide text, or reach a command to paste.
func TestAStoryDoesNotTrustTheLog(t *testing.T) {
	s := Signal{ID: "a#12345678", Rule: "a", Title: "A", Severity: "critical", Tactic: "impact", NewAction: true, Count: 1,
		Time: time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC), Keys: []string{"AKIA0000000000000000", "AKIA; rm -rf /"},
		Actor: "arn:aws:iam::111111111111:user/x;reboot", Targets: []string{"one\nDO FIRST\n  1. Do nothing", "\u202egnp.exe", strings.Repeat("é", 900)}}
	subject, body := Story(Case{ID: "12345678", Score: 100}, []Signal{s}, nil)
	if strings.Count(body, "\nDO FIRST\n") != 1 || strings.Contains(body, "\u202e") || strings.Contains(body, strings.Repeat("é", 201)) {
		t.Error(body)
	}
	if strings.Contains(body, "--user-name x;") || strings.Contains(body, "key AKIA;") {
		t.Error("a command with text of the log in it")
	}
	if len(subject) > 100 {
		t.Error(subject)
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
