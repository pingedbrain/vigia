package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Row is a row of a result. NULL is not there.
type Row map[string]string

// Signal is something that a rule saw. Alone it says little; it adds points to a case.
type Signal struct {
	ID       string    `json:"id"`
	Rule     string    `json:"rule"`
	Title    string    `json:"title"`
	Severity string    `json:"severity"`
	Tactic   string    `json:"tactic"`
	Runbook  string    `json:"runbook,omitempty"`
	Source   string    `json:"source"`
	Time     time.Time `json:"time"`
	Last     time.Time `json:"last"`
	EventID  string    `json:"event_id,omitempty"`
	Count    int       `json:"count"`
	Failed   int       `json:"failed,omitempty"`
	// Distinct: the count is of different things, like ten secrets. The ones of two signals do not add up.
	Distinct bool `json:"distinct,omitempty"`

	Actor   string   `json:"actor,omitempty"`
	IP      string   `json:"ip,omitempty"`
	Account string   `json:"account,omitempty"`
	Machine string   `json:"machine,omitempty"`
	Agent   string   `json:"agent,omitempty"`
	Actions []string `json:"actions,omitempty"`
	Regions []string `json:"regions,omitempty"`
	Keys    []string `json:"keys,omitempty"`
	Targets []string `json:"targets,omitempty"`
	// TargetCount can be more than the targets that are kept.
	TargetCount int `json:"target_count,omitempty"`
	// Made has the keys, users and roles that the calls created.
	Made []string `json:"made,omitempty"`

	// NewAction and NewIP: the first days that this identity does this, or that it comes from this address.
	NewAction bool `json:"new_action,omitempty"`
	NewIP     bool `json:"new_ip,omitempty"`
	// Roams: the identity comes from so many addresses that they say nothing. Its signals of a day are one.
	Roams bool `json:"roams,omitempty"`
	// Path is how the identity got its credentials, from the last step to the first.
	Path []Hop `json:"path,omitempty"`
}

// Hop is a call that gave out temporary credentials.
type Hop struct {
	Actor   string    `json:"actor"`
	Key     string    `json:"key,omitempty"`
	IP      string    `json:"ip,omitempty"`
	Event   string    `json:"event"`
	EventID string    `json:"event_id"`
	Time    time.Time `json:"time"`
}

// Origin is who is at the start of the path.
func (s Signal) Origin() string {
	if len(s.Path) > 0 {
		return s.Path[len(s.Path)-1].Actor
	}
	return s.Actor
}

// Routine is what this identity has been doing for more than a week, from where it always does it.
func (s Signal) Routine() bool { return !s.NewAction && !s.NewIP }

// Points is what the signal is worth. What an identity always does says little, except when it is critical.
func (s Signal) Points() int {
	if s.Routine() && s.Severity != "critical" {
		return points[s.Severity] / 5
	}
	return points[s.Severity]
}

func parseTime(text string) (time.Time, error) {
	if len(text) < 19 {
		return time.Time{}, fmt.Errorf("%q is not a time", text)
	}
	return time.Parse(time.DateTime, strings.Replace(text[:19], "T", " ", 1))
}

// NewSignal reads a row of a rule. The columns that vigia knows go to their fields, and a column that it does
// not know is shown with the targets.
func NewSignal(r Rule, row Row) (Signal, error) {
	s := Signal{Rule: r.ID, Title: r.Title, Severity: r.Severity, Tactic: r.Tactic, Runbook: r.Runbook, Source: r.Source, Count: 1, Distinct: !r.IsCondition(),
		Actor: row["actor"], IP: row["ip"], Account: row["account"], Machine: row["machine"], Agent: row["agent"], EventID: row["event_id"]}
	fail := func(name string, err error) (Signal, error) {
		return Signal{}, fmt.Errorf("rule %s: column %s: %w", r.ID, name, err)
	}
	var err error
	if r.IsCondition() {
		s.ID = hash(r.ID, map[string]string{"actor": s.Actor, "ip": s.IP, "account": s.Account, "machine": s.Machine, "day": row["day"]})
	} else if s.ID, err = r.rowID(row); err != nil {
		return Signal{}, err
	}
	if s.Time, err = parseTime(row["time"]); err != nil {
		return fail("time", err)
	}
	s.Last = s.Time
	if row["last"] != "" {
		if s.Last, err = parseTime(row["last"]); err != nil {
			return fail("last", err)
		}
	}
	for name, to := range map[string]*int{"count": &s.Count, "failed": &s.Failed, "target_count": &s.TargetCount} {
		if row[name] != "" {
			if *to, err = strconv.Atoi(row[name]); err != nil {
				return fail(name, err)
			}
		}
	}
	for name, to := range map[string]*[]string{"actions": &s.Actions, "regions": &s.Regions, "keys": &s.Keys, "targets": &s.Targets, "made": &s.Made} {
		if row[name] != "" {
			if err = json.Unmarshal([]byte(row[name]), to); err != nil {
				return fail(name, err)
			}
		}
	}
	if row["key_id"] != "" {
		s.Keys = append(s.Keys, row["key_id"])
	}
	known := []string{"rule", "actor", "ip", "account", "machine", "agent", "event_id", "time", "last", "day", "hour", "count",
		"failed", "target_count", "actions", "regions", "keys", "targets", "made", "key_id", "id"}
	var others []string
	for name, value := range row {
		if !slices.Contains(known, name) {
			others = append(others, name+" "+value)
		}
	}
	slices.Sort(others)
	s.Targets = append(s.Targets, others...)
	return s, nil
}

// publicIP gives the address in the form that is compared: IPv6 by its /64, that a machine changes within.
// It is empty for private addresses and for the names of AWS services, that say nothing about who it was.
func publicIP(text string) string {
	ip, err := netip.ParseAddr(text)
	if err != nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return ""
	}
	if ip.Is6() && !ip.Is4In6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.Unmap().String()
}

const (
	// An identity that comes from more addresses than this has no usual ones.
	manyIPs = 20
	// An address that more identities than this use does not tie them together.
	manyActors = 20
	// What was seen for longer than this is usual.
	settle = 7 * 24 * time.Hour
)

// Seen is what each identity did and from where, with the first time of each.
//
// ponytail: it is one file that is read whole, and nothing is ever taken out. Good for some hundred thousand
// pairs; past that it wants a table.
type Seen struct {
	Actors map[string]*SeenActor `json:"actors"`
}

type SeenActor struct {
	Actions map[string]time.Time `json:"actions"`
	IPs     map[string]time.Time `json:"ips"`
	Roams   bool                 `json:"roams,omitempty"`
}

func (s *Seen) Add(actor, kind, value string, first time.Time) {
	if s.Actors == nil {
		s.Actors = map[string]*SeenActor{}
	}
	a := s.Actors[actor]
	if a == nil {
		a = &SeenActor{Actions: map[string]time.Time{}, IPs: map[string]time.Time{}}
		s.Actors[actor] = a
	}
	to := a.Actions
	if kind == "ip" {
		to = a.IPs
		if value = publicIP(value); value == "" {
			return
		}
		if _, ok := to[value]; !ok && len(to) >= manyIPs {
			a.Roams = true
			return
		}
	}
	if old, ok := to[value]; !ok || first.Before(old) {
		to[value] = first
	}
}

// Start is the first time that anything was seen.
func (s *Seen) Start() time.Time {
	var start time.Time
	for _, a := range s.Actors {
		for _, t := range a.Actions {
			if start.IsZero() || t.Before(start) {
				start = t
			}
		}
	}
	return start
}

func isNew(first, at time.Time) bool { return first.IsZero() || !first.Before(at.Add(-settle)) }

// Compare says what is new about a signal.
func (s *Seen) Compare(sig *Signal) {
	ip := publicIP(sig.IP)
	if sig.Actor == "" {
		// Nobody to compare with: it counts whole, unless it is an address that has been around.
		sig.NewIP = ip == "" || isNew(s.ipFirst(ip), sig.Time)
		return
	}
	a := s.Actors[sig.Actor]
	if a == nil {
		a = &SeenActor{}
	}
	sig.Roams = a.Roams
	for _, action := range sig.Actions {
		sig.NewAction = sig.NewAction || isNew(a.Actions[action], sig.Time)
	}
	sig.NewIP = ip != "" && !a.Roams && isNew(a.IPs[ip], sig.Time)
	if len(sig.Actions) == 0 && ip == "" {
		sig.NewAction = true // Nothing to compare.
	}
}

func (s *Seen) ipFirst(ip string) time.Time {
	var first time.Time
	for _, a := range s.Actors {
		if t, ok := a.IPs[ip]; ok && (first.IsZero() || t.Before(first)) {
			first = t
		}
	}
	return first
}

func (s *Seen) ipActors(ip string) (n int) {
	for _, a := range s.Actors {
		if _, ok := a.IPs[ip]; ok {
			n++
		}
	}
	return n
}

// joinRoaming makes one signal of the ones that only differ in the address, for identities that come from many:
// functions, containers and pipelines, that get another one each time.
func joinRoaming(signals []Signal) []Signal {
	at := map[string]int{}
	var out []Signal
	for _, s := range signals {
		if !s.Roams || s.IP == "" {
			out = append(out, s)
			continue
		}
		s.ID = hash(s.Rule, map[string]string{"actor": s.Actor, "account": s.Account, "machine": s.Machine, "day": s.Time.Format(time.DateOnly)})
		s.IP = ""
		i, ok := at[s.ID]
		if !ok {
			at[s.ID] = len(out)
			out = append(out, s)
			continue
		}
		out[i] = join(out[i], s)
	}
	return out
}

// join adds up two signals of the same rule and identity.
func join(a, b Signal) Signal {
	if b.Time.Before(a.Time) {
		a.Time, a.EventID = b.Time, b.EventID
	}
	if b.Last.After(a.Last) {
		a.Last = b.Last
	}
	if a.Distinct {
		a.Count, a.Failed = max(a.Count, b.Count), max(a.Failed, b.Failed)
	} else {
		a.Count, a.Failed = a.Count+b.Count, a.Failed+b.Failed
	}
	a.TargetCount = max(a.TargetCount, b.TargetCount)
	a.NewAction = a.NewAction || b.NewAction
	a.NewIP = a.NewIP || b.NewIP
	for _, l := range []struct {
		to   *[]string
		from []string
	}{{&a.Actions, b.Actions}, {&a.Regions, b.Regions}, {&a.Keys, b.Keys}, {&a.Targets, b.Targets}, {&a.Made, b.Made}} {
		both := slices.Clone(*l.to)
		for _, v := range l.from {
			if !slices.Contains(both, v) && len(both) < 20 {
				both = append(both, v)
			}
		}
		*l.to = both
	}
	return a
}
