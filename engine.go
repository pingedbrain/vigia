package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"
)

// Checked is what a rule had already looked at: the rows that each day had then.
type Checked struct {
	Version string
	Rows    map[string]int64
}

type Finding struct {
	ID   string
	Rule Rule
	Row  Row
	Time time.Time
}

type Querier interface {
	Query(ctx context.Context, sql string) ([]Row, error)
	// Days gives the rows that a table has in each UTC day of event_time.
	Days(ctx context.Context, table string) (map[string]int64, error)
}

type Store interface {
	Checked(ctx context.Context, rule string) (Checked, error)
	SaveChecked(ctx context.Context, rule string, c Checked) error
	// Record keeps the finding if it is new, and says if somebody still has to be told about it.
	Record(ctx context.Context, f Finding) (pending bool, err error)
	Notified(ctx context.Context, f Finding) error
}

type Notifier interface {
	Notify(ctx context.Context, rule Rule, findings []Finding) error
}

// Engine runs the rules over what is new.
//
// New rows can belong to any day: logs arrive late. floe only adds rows, so a day whose count did not change
// has nothing new, and a day whose count did is checked whole. The findings that were already there are told
// apart by their id. A rule can therefore count things over an hour or a day.
type Engine struct {
	Rules    []Rule
	Tables   map[string]string // source -> database.table
	Lookback int               // days before today
	Querier  Querier
	Store    Store
	Notifier Notifier
	Now      func() time.Time
}

const inParallel = 4

// Run checks every rule. One that fails does not stop the others, and checks the same days in the next run.
func (e *Engine) Run(ctx context.Context) error {
	first := e.Now().UTC().AddDate(0, 0, -e.Lookback).Format(time.DateOnly)
	var errs []error
	days := map[string]map[string]int64{}
	for source, table := range e.Tables {
		all, err := e.Querier.Days(ctx, table)
		if err != nil {
			errs = append(errs, fmt.Errorf("days of %s: %w", table, err))
			continue
		}
		recent := map[string]int64{}
		for day, rows := range all {
			if day >= first {
				recent[day] = rows
			}
		}
		days[source] = recent
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	slots := make(chan struct{}, inParallel)
	for _, rule := range e.Rules {
		recent, ok := days[rule.Source]
		if !ok {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			if err := e.check(ctx, rule, recent); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("rule %s: %w", rule.ID, err))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

func (e *Engine) check(ctx context.Context, rule Rule, rows map[string]int64) error {
	before, err := e.Store.Checked(ctx, rule.ID)
	if err != nil {
		return err
	}
	if before.Version != rule.Version() {
		before.Rows = nil
	}
	var changed []string
	for day, n := range rows {
		if n != before.Rows[day] {
			changed = append(changed, day)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	sort.Strings(changed)

	table, err := QuotedTable(e.Tables[rule.Source], "")
	if err != nil {
		return err
	}
	sql, err := rule.Query(table, changed)
	if err != nil {
		return err
	}
	found, err := e.Querier.Query(ctx, sql)
	if err != nil {
		return err
	}
	var pending []Finding
	seen := map[string]bool{}
	for _, row := range found {
		id, err := rule.FindingID(row)
		if err != nil {
			return err
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		f := Finding{ID: id, Rule: rule, Row: row, Time: e.Now().UTC()}
		tell, err := e.Store.Record(ctx, f)
		if err != nil {
			return err
		}
		if tell {
			pending = append(pending, f)
		}
	}
	if len(pending) > 0 {
		if err := e.Notifier.Notify(ctx, rule, pending); err != nil {
			return err
		}
		for _, f := range pending {
			if err := e.Store.Notified(ctx, f); err != nil {
				return err
			}
		}
	}
	slog.Info("checked", "rule", rule.ID, "days", changed, "found", len(seen), "new", len(pending))
	// Last: whatever failed before this is checked again. The counts are from before the query, so rows that
	// arrived in between are checked again too.
	return e.Store.SaveChecked(ctx, rule.ID, Checked{Version: rule.Version(), Rows: rows})
}
