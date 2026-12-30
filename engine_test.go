package main

import (
	"context"
	"errors"
	"maps"
	"strings"
	"sync"
	"testing"
	"time"
)

var ctx = context.Background()

type fake struct {
	mu       sync.Mutex
	days     map[string]int64
	rows     []Row
	queries  []string
	checked  map[string]Checked
	findings map[string]bool // id -> notified
	told     []string
	failOn   string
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
	f.queries = append(f.queries, sql)
	if strings.Contains(sql, "broken") {
		return nil, errors.New("SYNTAX_ERROR")
	}
	return f.rows, f.step("query")
}

func (f *fake) Checked(_ context.Context, rule string) (Checked, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.checked[rule], nil
}

func (f *fake) SaveChecked(_ context.Context, rule string, c Checked) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checked[rule] = c
	return nil
}

func (f *fake) Record(_ context.Context, x Finding) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.findings[x.ID]; !ok {
		f.findings[x.ID] = false
	}
	return !f.findings[x.ID], nil
}

func (f *fake) Notified(_ context.Context, x Finding) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.step("notified"); err != nil {
		return err
	}
	f.findings[x.ID] = true
	return nil
}

func (f *fake) Notify(_ context.Context, _ Rule, all []Finding) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.step("notify"); err != nil {
		return err
	}
	for _, x := range all {
		f.told = append(f.told, x.Row["event_id"])
	}
	return nil
}

func setup(rules ...Rule) (*Engine, *fake) {
	f := &fake{checked: map[string]Checked{}, findings: map[string]bool{},
		days: map[string]int64{"2026-12-29": 10, "2026-12-30": 5}, rows: []Row{{"event_id": "a", "value": "1"}}}
	if len(rules) == 0 {
		rules = []Rule{{ID: "r", Source: "cloudtrail", SQL: "SELECT event_id FROM cloudtrail"}}
	}
	now := func() time.Time { return time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC) }
	return &Engine{Rules: rules, Tables: map[string]string{"cloudtrail": "floe.cloudtrail"}, Lookback: 7,
		Querier: f, Store: f, Notifier: f, Now: now}, f
}

func run(t *testing.T, e *Engine) {
	t.Helper()
	if err := e.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestAFindingIsToldOnce(t *testing.T) {
	e, f := setup()
	run(t, e)
	f.days["2026-12-30"] = 6
	f.rows = []Row{{"event_id": "a", "value": "2"}, {"event_id": "b"}, {"event_id": "b"}}
	run(t, e)
	if got := strings.Join(f.told, " "); got != "a b" {
		t.Fatalf("told %q", got)
	}
}

func TestOnlyDaysWithNewRowsAreChecked(t *testing.T) {
	e, f := setup()
	run(t, e)
	run(t, e)
	if len(f.queries) != 1 {
		t.Fatalf("%d queries: nothing changed since the first one", len(f.queries))
	}
	// A log that arrives three days late.
	f.days["2026-12-27"] = 1
	run(t, e)
	last := f.queries[len(f.queries)-1]
	if !strings.Contains(last, "'2026-12-27 00:00:00'") || strings.Contains(last, "'2026-12-30 00:00:00'") {
		t.Fatal(last)
	}
}

func TestDaysBeforeTheLookbackAreLeftOut(t *testing.T) {
	e, f := setup()
	f.days = map[string]int64{"2026-12-22": 9, "2026-12-23": 9}
	run(t, e)
	if strings.Contains(f.queries[0], ">= timestamp '2026-12-22") || !strings.Contains(f.queries[0], ">= timestamp '2026-12-23") {
		t.Fatal(f.queries[0])
	}
}

func TestAFailureIsTriedAgain(t *testing.T) {
	for _, step := range []string{"days", "query", "notify", "notified"} {
		e, f := setup()
		f.failOn = step
		if e.Run(ctx) == nil {
			t.Fatalf("%s failed and the run did not", step)
		}
		if step != "notified" && len(f.told) != 0 {
			t.Fatal("told before it could")
		}
		f.failOn, f.told = "", nil
		run(t, e)
		if len(f.told) != 1 {
			t.Fatalf("after %s failed: told %v", step, f.told)
		}
	}
}

func TestABrokenRuleDoesNotStopTheOthers(t *testing.T) {
	e, f := setup(Rule{ID: "bad", Source: "cloudtrail", SQL: "broken"}, Rule{ID: "good", Source: "cloudtrail", SQL: "SELECT 1"},
		Rule{ID: "other", Source: "dns", SQL: "SELECT 1"})
	err := e.Run(ctx)
	if err == nil || !strings.Contains(err.Error(), "rule bad: SYNTAX_ERROR") {
		t.Fatal(err)
	}
	if len(f.told) != 1 || len(f.queries) != 2 {
		t.Fatalf("told %v with %d queries", f.told, len(f.queries))
	}
}

func TestAChangedRuleChecksTheDaysAgain(t *testing.T) {
	e, f := setup()
	run(t, e)
	e.Rules[0].SQL += " -- wider"
	run(t, e)
	if len(f.queries) != 2 || len(f.told) != 1 {
		t.Fatalf("%d queries, told %v", len(f.queries), f.told)
	}
}
