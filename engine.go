package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Checked is what had already been looked at: the rows that each day had then.
type Checked struct {
	Version string           `json:"version"`
	Rows    map[string]int64 `json:"rows"`
}

type Querier interface {
	Query(ctx context.Context, sql string) ([]Row, error)
	// Days gives the rows that a table has in each UTC day of event_time.
	Days(ctx context.Context, table string) (map[string]int64, error)
}

type Store interface {
	Checked(ctx context.Context, name string) (Checked, error)
	SaveChecked(ctx context.Context, name string, c Checked) error
	// Seen is empty the first time.
	Seen(ctx context.Context) (*Seen, error)
	SaveSeen(ctx context.Context, s *Seen) error
	// Signals of the days from first to last. Saving one again replaces it.
	Signals(ctx context.Context, first, last time.Time) ([]Signal, error)
	SaveSignals(ctx context.Context, signals []Signal) error
	Cases(ctx context.Context) ([]Case, error)
	SaveCase(ctx context.Context, c Case) error
}

type Notifier interface {
	Notify(ctx context.Context, c Case, subject, body string) error
}

// Mute leaves out what is known to be fine: a rule, or "*", and an identity, that can have "*" in it.
type Mute struct{ Rule, Actor string }

func (m Mute) Matches(s Signal) bool {
	if m.Rule != "*" && m.Rule != s.Rule {
		return false
	}
	// path.Match does not let * go over a slash, and the ARN of a role can have several.
	ok, _ := path.Match(strings.ReplaceAll(m.Actor, "/", "\x01"), strings.ReplaceAll(s.Actor, "/", "\x01"))
	return ok
}

// Engine looks at what is new, and puts it together with what it saw in the last weeks.
//
// New rows can belong to any day: logs arrive late. floe only adds rows, so a day whose count did not change
// has nothing new, and a day whose count did is checked whole. A signal has the same id every time that it is
// found, so checking a day again changes nothing that was right.
type Engine struct {
	Rules    []Rule
	Mutes    []Mute
	Tables   map[string]string // source -> database.table
	From, To time.Time         // The days to check, both included.
	Querier  Querier
	Store    Store
	Notifier Notifier
	Now      func() time.Time
}

const (
	inParallel = 4
	// How long a case waits for the next step of an attack.
	caseDays = 30
	// How far back it learns what is usual, the first time.
	learnDays = 30
	// Calls to AssumeRole that lead to one another. AWS lets a session of a role ask for another one.
	maxHops = 6
)

// Run checks everything once. What fails does not stop the rest, and is checked again in the next run.
func (e *Engine) Run(ctx context.Context) error {
	first, last := e.From.Format(time.DateOnly), e.To.Format(time.DateOnly)
	var errs []error
	days := map[string]map[string]int64{}
	for source, table := range e.Tables {
		all, err := e.Querier.Days(ctx, table)
		if err != nil {
			errs = append(errs, fmt.Errorf("days of %s: %w", table, err))
			continue
		}
		days[source] = all
	}

	seen, err := e.learn(ctx, days["cloudtrail"])
	if err != nil {
		// Without it everything looks new, and that would be told.
		return errors.Join(append(errs, fmt.Errorf("what is usual: %w", err))...)
	}

	// Each job is one query: the conditions together, and every other rule alone.
	type job struct {
		name  string
		rules []Rule
	}
	jobs := []job{}
	var conditions []Rule
	for _, r := range e.Rules {
		if _, ok := days[r.Source]; !ok {
			continue
		}
		if r.IsCondition() {
			conditions = append(conditions, r)
		} else {
			jobs = append(jobs, job{r.ID, []Rule{r}})
		}
	}
	if len(conditions) > 0 {
		jobs = append(jobs, job{"conditions", conditions})
	}
	type done struct {
		name    string
		checked Checked
		signals []Signal
		err     error
	}
	results := make(chan done)
	slots := make(chan struct{}, inParallel)
	for _, j := range jobs {
		go func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			recent := map[string]int64{}
			for day, n := range days[j.rules[0].Source] {
				if day >= first && day <= last {
					recent[day] = n
				}
			}
			d := done{name: j.name, checked: Checked{Version: Version(j.rules...), Rows: recent}}
			d.signals, d.err = e.check(ctx, j.name, j.rules, d.checked)
			results <- d
		}()
	}
	var signals []Signal
	var checked []done
	for range jobs {
		d := <-results
		if d.err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", d.name, d.err))
		}
		// Some of the conditions can be fine when another one is not.
		signals = append(signals, d.signals...)
		if d.err == nil {
			checked = append(checked, d)
		}
	}

	start := seen.Start()
	signals = slices.DeleteFunc(signals, func(s Signal) bool {
		return slices.ContainsFunc(e.Mutes, func(m Mute) bool { return m.Matches(s) })
	})
	firstTime := map[string]bool{}
	for _, r := range e.Rules {
		firstTime[r.ID] = r.FirstTime
	}
	kept := signals[:0]
	for _, s := range signals {
		seen.Compare(&s)
		// In the first week of a table nothing is usual yet, so "the first time" says nothing.
		if firstTime[s.Rule] && (s.Routine() || isNew(start, s.Time)) {
			continue
		}
		kept = append(kept, s)
	}
	signals = joinRoaming(kept)
	if err := e.follow(ctx, signals, days["cloudtrail"]); err != nil {
		return errors.Join(append(errs, fmt.Errorf("where the credentials came from: %w", err))...)
	}
	if err := e.Store.SaveSignals(ctx, signals); err != nil {
		return errors.Join(append(errs, err)...)
	}
	if err := e.cases(ctx, seen, days["cloudtrail"]); err != nil {
		return errors.Join(append(errs, err)...)
	}
	// Last: whatever failed before this is checked again. The counts are from before the queries, so rows that
	// arrived in between are checked again too.
	for _, d := range checked {
		if err := e.Store.SaveChecked(ctx, d.name, d.checked); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// changed gives the days whose rows are not the ones of the last time.
func changed(before, now Checked) []string {
	var days []string
	for day, n := range now.Rows {
		if before.Version != now.Version || n != before.Rows[day] {
			days = append(days, day)
		}
	}
	slices.Sort(days)
	return days
}

// learn adds the new days to what each identity usually does. The first time it reads the last weeks.
func (e *Engine) learn(ctx context.Context, rows map[string]int64) (*Seen, error) {
	seen, err := e.Store.Seen(ctx)
	if err != nil || len(rows) == 0 {
		return seen, err
	}
	first := e.From.AddDate(0, 0, -learnDays).Format(time.DateOnly)
	now := Checked{Version: "1", Rows: map[string]int64{}}
	for day, n := range rows {
		if day >= first && day <= e.To.Format(time.DateOnly) {
			now.Rows[day] = n
		}
	}
	before, err := e.Store.Checked(ctx, "seen")
	if err != nil {
		return nil, err
	}
	if len(seen.Actors) == 0 {
		before = Checked{}
	}
	days := changed(before, now)
	if len(days) == 0 {
		return seen, nil
	}
	table, err := QuotedTable(e.Tables["cloudtrail"], "")
	if err != nil {
		return nil, err
	}
	sql, err := SeenQuery(table, days)
	if err != nil {
		return nil, err
	}
	found, err := e.Querier.Query(ctx, sql)
	if err != nil {
		return nil, err
	}
	for _, row := range found {
		t, err := parseTime(row["time"])
		if err != nil {
			return nil, err
		}
		seen.Add(row["actor"], row["kind"], row["value"], t)
	}
	if err := e.Store.SaveSeen(ctx, seen); err != nil {
		return nil, err
	}
	return seen, e.Store.SaveChecked(ctx, "seen", now)
}

func (e *Engine) check(ctx context.Context, name string, rules []Rule, now Checked) ([]Signal, error) {
	before, err := e.Store.Checked(ctx, name)
	if err != nil {
		return nil, err
	}
	days := changed(before, now)
	if len(days) == 0 {
		return nil, nil
	}
	signals, err := e.run(ctx, rules, days)
	slog.Info("checked", "what", name, "rules", len(rules), "days", days, "found", len(signals))
	return signals, err
}

// run makes the query of a rule, or of many conditions. If the conditions fail together it tries each half, so
// that one that is wrong does not stop the others.
func (e *Engine) run(ctx context.Context, rules []Rule, days []string) ([]Signal, error) {
	table, err := QuotedTable(e.Tables[rules[0].Source], "")
	if err != nil {
		return nil, err
	}
	var sql string
	if rules[0].IsCondition() {
		sql, err = ConditionsQuery(rules, table, days)
	} else {
		sql, err = rules[0].Query(table, days)
	}
	if err != nil {
		return nil, err
	}
	rows, err := e.Querier.Query(ctx, sql)
	if err != nil && len(rules) > 1 && ctx.Err() == nil {
		half := len(rules) / 2
		a, errA := e.run(ctx, rules[:half], days)
		b, errB := e.run(ctx, rules[half:], days)
		return append(a, b...), errors.Join(errA, errB)
	}
	if err != nil {
		return nil, fmt.Errorf("rule %s: %w", rules[0].ID, err)
	}
	byID := map[string]Rule{}
	for _, r := range rules {
		byID[r.ID] = r
	}
	var signals []Signal
	for _, row := range rows {
		rule := rules[0]
		if rule.IsCondition() {
			rule = byID[row["rule"]]
		}
		s, err := NewSignal(rule, row)
		if err != nil {
			return nil, err
		}
		signals = append(signals, s)
	}
	return signals, nil
}

// follow finds who asked for the temporary keys of each signal, and who asked for theirs, up to the start.
func (e *Engine) follow(ctx context.Context, signals []Signal, rows map[string]int64) error {
	if len(rows) == 0 {
		return nil
	}
	table, err := QuotedTable(e.Tables["cloudtrail"], "")
	if err != nil {
		return err
	}
	issued := map[string]Hop{}
	asked := map[string]bool{}
	wanted := map[string]map[string]bool{} // key -> the days when it can have been given out
	want := func(key string, from, to time.Time) {
		if !strings.HasPrefix(key, "ASIA") || asked[key] {
			return
		}
		if wanted[key] == nil {
			wanted[key] = map[string]bool{}
		}
		// A session lasts 36 hours at most.
		for day := from.AddDate(0, 0, -2); !day.After(to); day = day.AddDate(0, 0, 1) {
			wanted[key][day.Format(time.DateOnly)] = true
		}
	}
	for _, s := range signals {
		if strings.Contains(s.Actor, "/AWSReservedSSO_") {
			continue // The name of the person is already there.
		}
		for _, k := range s.Keys {
			want(k, s.Time, s.Last)
		}
	}
	for hop := 0; hop < maxHops && len(wanted) > 0; hop++ {
		dayset := map[string]bool{}
		for key, days := range wanted {
			asked[key] = true
			for day := range days {
				if rows[day] > 0 {
					dayset[day] = true
				}
			}
		}
		keys := slices.Sorted(maps.Keys(wanted))
		wanted = map[string]map[string]bool{}
		if len(dayset) == 0 {
			break
		}
		for chunk := range slices.Chunk(keys, 1000) {
			sql, err := IssuedQuery(table, slices.Sorted(maps.Keys(dayset)), chunk)
			if err != nil {
				return err
			}
			if sql == "" {
				continue
			}
			found, err := e.Querier.Query(ctx, sql)
			if err != nil {
				return err
			}
			for _, row := range found {
				t, err := parseTime(row["time"])
				if err != nil {
					return err
				}
				// Between two accounts the call is in the log of both, and only the one of the caller has the key.
				if old, ok := issued[row["issued"]]; ok && (old.Key != "" || row["key"] == "") {
					continue
				}
				issued[row["issued"]] = Hop{Actor: row["actor"], Key: row["key"], IP: row["ip"], Event: row["event"], EventID: row["event_id"], Time: t}
				want(row["key"], t, t)
			}
		}
	}
	for i, s := range signals {
		for _, k := range s.Keys {
			var hops []Hop
			for hop, ok := issued[k]; ok && len(hops) < maxHops; hop, ok = issued[hop.Key] {
				hops = append(hops, hop)
			}
			if len(hops) > 0 {
				signals[i].Path = hops
				break
			}
		}
	}
	return nil
}

func (e *Engine) cases(ctx context.Context, seen *Seen, rows map[string]int64) error {
	signals, err := e.Store.Signals(ctx, e.To.AddDate(0, 0, -caseDays), e.To)
	if err != nil {
		return err
	}
	before, err := e.Store.Cases(ctx)
	if err != nil {
		return err
	}
	closed := map[string]bool{}
	for _, c := range before {
		if c.Status == "closed" {
			for _, id := range c.Signals {
				closed[id] = true
			}
		}
	}
	signals = slices.DeleteFunc(signals, func(s Signal) bool { return closed[s.ID] })
	cases, of := Update(Group(signals, seen), before)
	var errs []error
	for _, c := range cases {
		if c.Status == "open" && HasNews(c, of[c.ID]) {
			around, err := e.around(ctx, of[c.ID], seen, rows)
			if err != nil {
				// The case is worth telling without it.
				errs = append(errs, fmt.Errorf("case %s: what else they did: %w", c.ID, err))
			}
			subject, body := Story(c, of[c.ID], around)
			if err := e.Notifier.Notify(ctx, c, subject, body); err != nil {
				errs = append(errs, fmt.Errorf("case %s: %w", c.ID, err))
				continue
			}
			c.ToldScore, c.ToldAt = c.Score, e.Now().UTC()
			_, c.ToldCritical = Score(of[c.ID])
			slog.Info("told", "case", c.ID, "score", c.Score, "signals", len(c.Signals))
		}
		if err := e.Store.SaveCase(ctx, c); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// around asks for everything that came from the new addresses of a case. A stolen key also has the good work of
// its owner, so the whole key is asked for only when there is no address to tell them apart.
func (e *Engine) around(ctx context.Context, signals []Signal, seen *Seen, rows map[string]int64) ([]Around, error) {
	keys := distinct(signals, func(s Signal) []string {
		if s.Routine() || s.NewIP {
			return nil
		}
		return s.Keys
	})
	ips := distinct(signals, func(s Signal) []string {
		if ip := publicIP(s.IP); s.NewIP && ip != "" && seen.ipActors(ip) <= manyActors {
			return []string{s.IP}
		}
		return nil
	})
	var days []string
	for day := range rows {
		if day >= signals[0].Time.Format(time.DateOnly) && day <= signals[len(signals)-1].Last.Format(time.DateOnly) {
			days = append(days, day)
		}
	}
	if len(days) == 0 || len(keys)+len(ips) == 0 {
		return nil, nil
	}
	slices.Sort(days)
	table, err := QuotedTable(e.Tables["cloudtrail"], "")
	if err != nil {
		return nil, err
	}
	sql, err := AroundQuery(table, days, keys[:min(len(keys), 500)], ips[:min(len(ips), 500)])
	if err != nil {
		return nil, err
	}
	found, err := e.Querier.Query(ctx, sql)
	if err != nil {
		return nil, err
	}
	var all []Around
	for _, row := range found {
		a := Around{Action: row["action"]}
		a.Count, _ = strconv.Atoi(row["count"])
		a.Failed, _ = strconv.Atoi(row["failed"])
		a.Actors, _ = strconv.Atoi(row["actors"])
		all = append(all, a)
	}
	return all, nil
}
