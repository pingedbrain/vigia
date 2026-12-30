package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

var ctx = context.Background()

// fake answers each kind of query with its own rows.
type fake struct {
	Memory
	mu                          sync.Mutex
	days                        map[string]int64
	usual, found, issued, count []Row
	queries                     []string
	told                        []string
	failOn                      string
}

func (f *fake) step(name string) error {
	if f.failOn == name {
		return errors.New(name + " is down")
	}
	return nil
}

func (f *fake) Days(context.Context, string) (map[string]int64, error) {
	return maps.Clone(f.days), f.step("days")
}

func (f *fake) Query(_ context.Context, sql string) ([]Row, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.Contains(sql, "ARRAY['action', 'ip']"):
		return f.usual, f.step("usual")
	case strings.Contains(sql, " AS issued"):
		var rows []Row
		for _, r := range f.issued {
			if strings.Contains(sql, "'"+r["issued"]+"'") {
				rows = append(rows, r)
			}
		}
		return rows, f.step("issued")
	case strings.Contains(sql, "LIMIT 60"):
		return f.count, f.step("around")
	}
	f.queries = append(f.queries, sql)
	if strings.Contains(sql, "broken") {
		return nil, errors.New("SYNTAX_ERROR")
	}
	var rows []Row
	for _, r := range f.found {
		if strings.Contains(sql, "'"+r["rule"]+"'") {
			rows = append(rows, r)
		}
	}
	return rows, f.step("query")
}

func (f *fake) SaveSignals(ctx context.Context, s []Signal) error {
	if err := f.step("save"); err != nil {
		return err
	}
	return f.Memory.SaveSignals(ctx, s)
}

func (f *fake) Notify(_ context.Context, _ Case, subject, body string) error {
	if err := f.step("notify"); err != nil {
		return err
	}
	f.told = append(f.told, subject+"\n"+body)
	return nil
}

func rule(id, severity, tactic string) Rule {
	return Rule{ID: id, Title: id, Severity: severity, Tactic: tactic, Source: "cloudtrail", SQL: "WHERE event_name = '" + id + "'"}
}

func setup(rules ...Rule) (*Engine, *fake) {
	f := &fake{days: map[string]int64{"2026-12-01": 1, "2026-12-29": 10, "2026-12-30": 5},
		usual: []Row{{"actor": "old", "kind": "action", "value": "x:Usual", "time": "2026-12-01 00:00:00.000"}}}
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	return &Engine{Rules: rules, Tables: map[string]string{"cloudtrail": "floe.cloudtrail"}, From: now.AddDate(0, 0, -7), To: now,
		Querier: f, Store: f, Notifier: f, Now: func() time.Time { return now }}, f
}

func found(rule, actor, ip, time string, more ...string) Row {
	r := Row{"rule": rule, "actor": actor, "ip": ip, "time": time, "day": time[:10], "count": "1",
		"event_id": rule + "-" + actor, "actions": `["x:` + rule + `"]`}
	for i := 0; i < len(more); i += 2 {
		r[more[i]] = more[i+1]
	}
	return r
}

func run(t *testing.T, e *Engine) {
	t.Helper()
	if err := e.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

func open(f *fake) (cases []Case) {
	for _, c := range f.cases {
		if c.Status == "open" {
			cases = append(cases, c)
		}
	}
	slices.SortFunc(cases, func(a, b Case) int { return b.Score - a.Score })
	return cases
}

func TestACriticalSignalIsToldOnce(t *testing.T) {
	e, f := setup(rule("a", "critical", "impact"))
	f.found = []Row{found("a", "ana", "", "2026-12-30 10:00:00")}
	run(t, e)
	f.days["2026-12-30"] = 6
	f.found[0]["count"] = "2"
	run(t, e)
	if len(f.told) != 1 || !strings.Contains(f.told[0], "[critical]") || !strings.Contains(f.told[0], "[event a-ana]") {
		t.Fatal(f.told)
	}
}

func TestWeakSignalsMakeACaseTogether(t *testing.T) {
	e, f := setup(rule("a", "medium", "discovery"), rule("b", "medium", "execution"), rule("c", "medium", "persistence"))
	// Three identities, one address, two weeks between them.
	e.From = e.To.AddDate(0, 0, -20)
	f.days["2026-12-14"] = 1
	f.found = []Row{found("a", "ana", "203.0.113.7", "2026-12-14 10:00:00"), found("b", "bob", "203.0.113.7", "2026-12-14 11:00:00")}
	run(t, e)
	if len(f.told) != 0 {
		t.Fatal("two of them are not enough", f.told)
	}
	f.days["2026-12-30"] = 6
	f.found = append(f.found, found("c", "eve", "203.0.113.7", "2026-12-30 10:00:00"))
	run(t, e)
	cases := open(f)
	if len(cases) != 1 || cases[0].Score != 95 || len(cases[0].Signals) != 3 {
		t.Fatal(cases)
	}
	// The same thing again does not make it worse. A new one does.
	f.days["2026-12-30"] = 7
	f.found = append(f.found, found("a", "eve", "203.0.113.7", "2026-12-30 11:00:00"))
	run(t, e)
	if len(f.told) != 0 {
		t.Fatal(f.told)
	}
	e.Rules = append(e.Rules, rule("d", "low", "impact"))
	f.found = append(f.found, found("d", "eve", "203.0.113.7", "2026-12-30 11:30:00"))
	run(t, e)
	if len(f.told) != 1 || !strings.Contains(f.told[0], "4 tactics, 3 identities") {
		t.Fatal(f.told)
	}
}

func TestAnOfficeDoesNotTiePeopleTogether(t *testing.T) {
	e, f := setup(rule("a", "high", "discovery"), rule("b", "high", "execution"))
	f.usual = append(f.usual, Row{"actor": "carla", "kind": "ip", "value": "198.51.100.1", "time": "2026-12-01 00:00:00"})
	f.found = []Row{found("a", "ana", "198.51.100.1", "2026-12-30 10:00:00"), found("b", "bob", "198.51.100.1", "2026-12-30 11:00:00")}
	run(t, e)
	if got := open(f); len(got) != 2 || len(f.told) != 0 {
		t.Fatal(got)
	}
}

// Functions and pipelines get another address each time, and one that somebody else had before.
func TestAddressesOfWhoRoamsTieNothing(t *testing.T) {
	e, f := setup(rule("a", "high", "discovery"), rule("b", "high", "execution"))
	for i := range 25 {
		for _, who := range []string{"fn1", "fn2"} {
			f.usual = append(f.usual, Row{"actor": who, "kind": "ip", "value": fmt.Sprintf("203.0.113.%d", i), "time": "2026-12-30 00:00:00"})
		}
		f.found = append(f.found, found("a", "fn1", fmt.Sprintf("203.0.113.%d", i), "2026-12-30 10:00:00"))
	}
	f.found = append(f.found, found("b", "fn2", "203.0.113.5", "2026-12-30 11:00:00"))
	run(t, e)
	if got := open(f); len(got) != 2 || len(f.signals) != 2 || f.signals[got[0].Signals[0]].Count+f.signals[got[1].Signals[0]].Count != 26 {
		t.Fatal(got)
	}
}

func TestWhatIsUsualIsWorthLittleAndTiesNothing(t *testing.T) {
	first := rule("c", "medium", "credential-access")
	first.FirstTime = true
	e, f := setup(rule("a", "high", "persistence"), rule("b", "high", "privilege-escalation"), first)
	for _, action := range []string{"a", "b", "c"} {
		f.usual = append(f.usual, Row{"actor": "ci", "kind": "action", "value": "x:" + action, "time": "2026-12-01 00:00:00"})
	}
	// The pipeline makes a role, as every day, and the role does something new.
	f.found = []Row{found("a", "ci", "", "2026-12-30 10:00:00", "made", `["arn:aws:iam::1:role/new"]`), found("b", "ci", "", "2026-12-30 10:01:00"),
		found("c", "ci", "", "2026-12-30 10:02:00"), found("a", "arn:aws:iam::1:role/new", "", "2026-12-30 10:03:00")}
	run(t, e)
	if got := open(f); len(got) != 1 || got[0].Score != 50 || len(f.told) != 0 {
		t.Fatal(got)
	}
	if len(f.signals) != 3 {
		t.Fatal("a first time that is not one was kept")
	}
}

func TestTheFirstWeekOfATableIsNotNews(t *testing.T) {
	r := rule("a", "medium", "discovery")
	r.FirstTime = true
	e, f := setup(r)
	f.usual[0]["time"] = "2026-12-28 00:00:00"
	f.found = []Row{found("a", "ana", "", "2026-12-30 10:00:00")}
	run(t, e)
	if len(f.signals) != 0 {
		t.Fatal(f.signals)
	}
}

func TestARoleIsFollowedToWhoeverAskedForIt(t *testing.T) {
	const one, two = "ASIA1111111111111111", "ASIA2222222222222222"
	e, f := setup(rule("a", "high", "persistence"), rule("b", "high", "impact"))
	f.found = []Row{found("a", "arn:aws:iam::111111111111:user/ana", "", "2026-12-29 09:00:00", "keys", `["AKIA0000000000000000"]`),
		found("b", "arn:aws:iam::222222222222:role/far", "", "2026-12-30 10:00:00", "keys", `["`+two+`"]`, "made", `["AKIA0000000000000000"]`)}
	f.issued = []Row{
		// The other account only knows that somebody from the first one asked.
		{"issued": two, "actor": "account 1", "event": "AssumeRole", "event_id": "e0", "time": "2026-12-30 09:30:00"},
		{"issued": two, "actor": "arn:aws:iam::111111111111:role/near", "key": one, "event": "AssumeRole", "event_id": "e2", "time": "2026-12-30 09:30:00"},
		{"issued": one, "actor": "arn:aws:iam::111111111111:user/ana", "key": "AKIA0000000000000000", "event": "AssumeRole", "event_id": "e1", "time": "2026-12-30 09:00:00"}}
	run(t, e)
	if got := open(f); len(got) != 1 || len(f.told) != 1 {
		t.Fatal(got)
	}
	if strings.Count(f.told[0], "Turn off the key") != 1 {
		t.Error("the same key twice")
	}
	for _, want := range []string{"AssumeRole by role/near (event e2); AssumeRole by user/ana (event e1)", "Turn off the key AKIA0000000000000000",
		"--user-name ana", "Revoke the sessions of role/far"} {
		if !strings.Contains(f.told[0], want) {
			t.Errorf("no %q in %s", want, f.told[0])
		}
	}
}

func TestAClosedCaseStaysClosed(t *testing.T) {
	e, f := setup(rule("a", "critical", "impact"))
	f.found = []Row{found("a", "ana", "", "2026-12-29 10:00:00")}
	run(t, e)
	c := open(f)[0]
	c.Status = "closed"
	f.SaveCase(ctx, c)
	f.days["2026-12-29"] = 11
	run(t, e)
	if len(f.told) != 1 || len(open(f)) != 0 {
		t.Fatal(f.told)
	}
	// The same person, another day.
	f.days["2026-12-30"] = 11
	f.found = append(f.found, found("a", "ana", "", "2026-12-30 10:00:00"))
	run(t, e)
	if len(f.told) != 2 || len(open(f)) != 1 {
		t.Fatal(len(f.told), open(f))
	}
}

func TestTwoCasesBecomeOne(t *testing.T) {
	e, f := setup(rule("a", "critical", "impact"), rule("b", "medium", "persistence"))
	f.found = []Row{found("a", "ana", "", "2026-12-29 10:00:00", "keys", `["k1"]`), found("a", "bob", "", "2026-12-30 10:00:00", "keys", `["k2"]`)}
	run(t, e)
	if len(open(f)) != 2 || len(f.told) != 2 {
		t.Fatal(open(f))
	}
	f.days["2026-12-30"] = 11
	f.found = append(f.found, found("b", "ana", "", "2026-12-30 11:00:00", "made", `["k2"]`))
	run(t, e)
	merged := 0
	for _, c := range f.cases {
		if c.Status == "merged" && c.Into == open(f)[0].ID {
			merged++
		}
	}
	if len(open(f)) != 1 || merged != 1 || len(f.told) != 3 || !strings.Contains(f.told[2], "Update of case") {
		t.Fatal(f.cases, len(f.told))
	}
}

func TestMuted(t *testing.T) {
	e, f := setup(rule("a", "critical", "impact"), rule("b", "critical", "impact"))
	e.Mutes = []Mute{{"a", "arn:aws:iam::*:role/ci"}}
	f.found = []Row{found("a", "arn:aws:iam::1:role/ci", "", "2026-12-30 10:00:00"), found("b", "arn:aws:iam::1:role/ci", "", "2026-12-30 10:00:00")}
	run(t, e)
	if len(f.signals) != 1 {
		t.Fatal(f.signals)
	}
}

func TestOnlyDaysWithNewRowsAreChecked(t *testing.T) {
	e, f := setup(rule("a", "critical", "impact"))
	f.days["2026-12-22"] = 9
	run(t, e)
	run(t, e)
	if len(f.queries) != 1 || strings.Contains(f.queries[0], "2026-12-22 ") {
		t.Fatal(f.queries)
	}
	// A log that arrives three days late.
	f.days["2026-12-27"] = 1
	run(t, e)
	last := f.queries[len(f.queries)-1]
	if !strings.Contains(last, ">= timestamp '2026-12-27 00:00:00'") || strings.Contains(last, "'2026-12-30 00:00:00'") {
		t.Fatal(last)
	}
}

func TestAFailureIsTriedAgain(t *testing.T) {
	for _, step := range []string{"days", "usual", "query", "issued", "save", "notify"} {
		e, f := setup(rule("a", "critical", "impact"))
		f.found = []Row{found("a", "ana", "", "2026-12-30 10:00:00", "keys", `["ASIA1111111111111111"]`)}
		f.failOn = step
		if e.Run(ctx) == nil {
			t.Fatalf("%s failed and the run did not", step)
		}
		if len(f.told) != 0 {
			t.Fatal("told before it could")
		}
		f.failOn = ""
		run(t, e)
		if len(f.told) != 1 {
			t.Fatalf("after %s failed: told %v", step, f.told)
		}
	}
}

func TestACaseIsToldEvenIfTheRestCannotBeAsked(t *testing.T) {
	e, f := setup(rule("a", "critical", "impact"))
	f.found = []Row{found("a", "ana", "", "2026-12-30 10:00:00", "keys", `["AKIA1111111111111111"]`)}
	f.failOn = "around"
	if e.Run(ctx) == nil || len(f.told) != 1 {
		t.Fatal(f.told)
	}
}

func TestABrokenConditionDoesNotStopTheOthers(t *testing.T) {
	bad := rule("bad", "critical", "impact")
	bad.SQL = "WHERE broken"
	e, f := setup(rule("a", "critical", "impact"), rule("b", "critical", "impact"), bad, rule("c", "critical", "impact"))
	f.found = []Row{found("a", "ana", "", "2026-12-30 10:00:00"), found("c", "bob", "", "2026-12-30 10:00:00")}
	err := e.Run(ctx)
	if err == nil || !strings.Contains(err.Error(), "rule bad: SYNTAX_ERROR") || strings.Contains(err.Error(), "rule a") {
		t.Fatal(err)
	}
	if len(f.told) != 2 {
		t.Fatal(f.told)
	}
}
