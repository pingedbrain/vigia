package main

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Case is an attack, or what looks like one: signals that share an identity, a key, an address or a machine.
type Case struct {
	ID      string   `json:"id"`
	Status  string   `json:"status"` // open, closed, merged
	Into    string   `json:"into,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Signals []string `json:"signals"`
	Score   int      `json:"score"`
	// What the last message said, to know when there is something to add.
	ToldScore    int       `json:"told_score,omitempty"`
	ToldCritical int       `json:"told_critical,omitempty"`
	ToldAt       time.Time `json:"told_at,omitzero"`
	First        time.Time `json:"first"`
	Last         time.Time `json:"last"`
	Summary      string    `json:"summary"`
}

const (
	tellAt      = 100 // The score that makes a case worth a message.
	tellAgain   = 25  // What it has to grow for another one.
	tacticBonus = 10  // Each tactic after the first: a sequence is worth more than its parts.
)

// Score counts each rule once, however many times it matched: the same thing fifty times is one thing.
func Score(signals []Signal) (score, critical int) {
	best := map[string]int{}
	seen := map[string]bool{}
	for _, s := range signals {
		best[s.Rule] = max(best[s.Rule], s.Points())
		if !s.Routine() || s.Severity == "critical" {
			seen[s.Tactic] = true
		}
		if s.Severity == "critical" {
			critical++
		}
	}
	for _, p := range best {
		score += p
	}
	return score + tacticBonus*max(0, len(seen)-1), critical
}

// links are the names under which a signal can be tied to another.
func links(s Signal, freshIP func(string) bool) []string {
	var names []string
	add := func(kind, value string) {
		if value != "" {
			names = append(names, kind+" "+value)
		}
	}
	add("who", s.Actor)
	for _, k := range s.Keys {
		add("key", k)
	}
	for _, hop := range s.Path {
		add("key", hop.Key)
	}
	add("who", s.Origin())
	add("machine", s.Machine)
	for _, m := range s.Made {
		if strings.HasPrefix(m, "arn:") {
			add("who", m)
		} else {
			add("key", m)
		}
	}
	// The addresses of the clouds go from one customer to the next: one that roams does not own them.
	if ip := publicIP(s.IP); ip != "" && !s.Roams && freshIP(ip) {
		add("ip", ip)
	}
	return names
}

// Group ties the signals together. Two that share a link are in the same group, and so on.
//
// What is usual ties nothing: a pipeline that creates every role, or an office where everybody works, would put
// the whole company in one case. It only goes along with the case of its own identity, as context.
//
// An address is a link only if it was new when its first signal came, and if few identities use it. An
// attacker's address passes; the one of an office or of a NAT gateway, that was there before, does not.
func Group(signals []Signal, seen *Seen) [][]Signal {
	firstSignal := map[string]time.Time{}
	for _, s := range signals {
		if ip := publicIP(s.IP); ip != "" {
			if t, ok := firstSignal[ip]; !ok || s.Time.Before(t) {
				firstSignal[ip] = s.Time
			}
		}
	}
	fresh := map[string]bool{}
	for ip, t := range firstSignal {
		fresh[ip] = isNew(seen.ipFirst(ip), t) && seen.ipActors(ip) <= manyActors
	}

	parent := make([]int, len(signals))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		if parent[i] != i {
			parent[i] = find(parent[i])
		}
		return parent[i]
	}
	owner := map[string]int{}
	usual := func(s Signal) bool { return s.Routine() && s.Severity != "critical" }
	for i, s := range signals {
		if usual(s) {
			continue
		}
		for _, name := range links(s, func(ip string) bool { return fresh[ip] }) {
			if j, ok := owner[name]; ok {
				parent[find(i)] = find(j)
			} else {
				owner[name] = i
			}
		}
	}
	groups := map[int][]Signal{}
	for i, s := range signals {
		if usual(s) {
			j, ok := owner["who "+s.Actor]
			if !ok || s.Actor == "" {
				continue
			}
			parent[i] = find(j)
		}
		groups[find(i)] = append(groups[find(i)], s)
	}
	var all [][]Signal
	for _, g := range groups {
		slices.SortFunc(g, func(a, b Signal) int { return cmp.Or(a.Time.Compare(b.Time), cmp.Compare(a.ID, b.ID)) })
		all = append(all, g)
	}
	slices.SortFunc(all, func(a, b []Signal) int {
		return cmp.Or(a[0].Time.Compare(b[0].Time), cmp.Compare(a[0].ID, b[0].ID))
	})
	return all
}

// Update puts the groups into cases. A group with signals of a case that is already there keeps its name; if it
// has signals of several, they become the oldest one. The signals of closed cases must not come here.
func Update(groups [][]Signal, before []Case) (cases []Case, of map[string][]Signal) {
	caseOf := map[string]*Case{}
	for i := range before {
		if before[i].Status == "open" {
			for _, id := range before[i].Signals {
				caseOf[id] = &before[i]
			}
		}
	}
	of = map[string][]Signal{}
	for _, g := range groups {
		olds := map[string]*Case{}
		for _, s := range g {
			if c := caseOf[s.ID]; c != nil {
				olds[c.ID] = c
			}
		}
		c := Case{ID: strings.SplitN(g[0].ID, "#", 2)[1][:8], Status: "open"}
		sorted := slices.SortedFunc(maps.Values(olds), func(a, b *Case) int {
			return cmp.Or(a.First.Compare(b.First), cmp.Compare(a.ID, b.ID))
		})
		if len(sorted) > 0 {
			c = *sorted[0]
			for _, other := range sorted[1:] {
				c.ToldScore = max(c.ToldScore, other.ToldScore)
				c.ToldCritical += other.ToldCritical
				cases = append(cases, Case{ID: other.ID, Status: "merged", Into: c.ID, First: other.First, Last: other.Last,
					Summary: other.Summary})
			}
		}
		c.Signals = nil
		for _, s := range g {
			c.Signals = append(c.Signals, s.ID)
			if c.Last.Before(s.Last) {
				c.Last = s.Last
			}
		}
		c.First = g[0].Time
		c.Score, _ = Score(g)
		c.Summary = summary(g)
		cases = append(cases, c)
		of[c.ID] = g
	}
	return cases, of
}

// HasNews says if somebody has to be told about the case, for the first time or again.
func HasNews(c Case, signals []Signal) bool {
	_, critical := Score(signals)
	if c.Score < tellAt {
		return false
	}
	return c.ToldAt.IsZero() || c.Score >= c.ToldScore+tellAgain || critical > c.ToldCritical
}

func distinct(signals []Signal, of func(Signal) []string) []string {
	var all []string
	for _, s := range signals {
		for _, v := range of(s) {
			if v != "" && !slices.Contains(all, v) {
				all = append(all, v)
			}
		}
	}
	return all
}

func count(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	if base, ok := strings.CutSuffix(one, "ity"); ok {
		return fmt.Sprintf("%d %sities", n, base)
	}
	return fmt.Sprintf("%d %ss", n, one)
}

func summary(signals []Signal) string {
	if rules := distinct(signals, func(s Signal) []string { return []string{s.Title} }); len(rules) == 1 {
		return rules[0]
	}
	parts := []string{count(len(distinct(signals, func(s Signal) []string { return []string{s.Tactic} })), "tactic")}
	if n := len(distinct(signals, func(s Signal) []string { return []string{s.Actor} })); n > 0 {
		parts = append(parts, count(n, "identity"))
	}
	if n := len(distinct(signals, func(s Signal) []string { return []string{s.Account} })); n > 0 {
		parts = append(parts, count(n, "account"))
	}
	days := int(signals[len(signals)-1].Last.Sub(signals[0].Time).Hours()/24) + 1
	return strings.Join(parts, ", ") + " in " + count(days, "day")
}

// clean is for text that comes from the log: whoever acted could write it.
func clean(text string) string {
	text = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || (r >= 0x80 && r < 0xa0) || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return '?'
		}
		return r
	}, text)
	if r := []rune(text); len(r) > 200 {
		text = string(r[:200]) + "…"
	}
	return text
}

var ssoRole = regexp.MustCompile(`/AWSReservedSSO_(.+)_[0-9a-f]{16}/(.+)$`)

// short is the name of an identity for people: "user/ana", "role/app", "ana@example.com (AdministratorAccess)".
func short(arn string) string {
	if m := ssoRole.FindStringSubmatch(arn); m != nil {
		return clean(m[2] + " (" + m[1] + ")")
	}
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) == 6 && parts[0] == "arn" {
		return clean(parts[5])
	}
	return clean(arn)
}

func some(values []string, most int, each func(string) string) string {
	var out []string
	for i, v := range values {
		if i == most {
			out = append(out, fmt.Sprintf("and %d more", len(values)-most))
			break
		}
		out = append(out, each(v))
	}
	return strings.Join(out, ", ")
}

// Around is one kind of call that the identities of a case made, with a rule or without one.
type Around struct {
	Action                string
	Count, Failed, Actors int
}

var (
	keyID    = regexp.MustCompile(`^AKIA[A-Z0-9]{12,}$`)
	userARN  = regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:user/([\w+=,.@/-]+)$`)
	roleARN  = regexp.MustCompile(`^arn:aws[a-z-]*:iam::\d{12}:role/([\w+=,.@/-]+?)(?:/[\w+=,.@-]+)?$`)
	maxLines = 60
)

// Story tells the case from the start: who, what happened in order, what they made, what else they did, and what
// to do first. It only says what is in the log, and each step has the id of its event.
func Story(c Case, signals []Signal, around []Around) (subject, body string) {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	_, critical := Score(signals)
	level := "high"
	if critical > 0 || c.Score >= 2*tellAt {
		level = "critical"
	}
	what := "Case " + c.ID
	if !c.ToldAt.IsZero() {
		what = "Update of case " + c.ID
	}
	subject = fmt.Sprintf("[%s] %s: %s", level, what, c.Summary)

	line("%s: %s", what, c.Summary)
	line("Score %d (a case is told at %d). From %s to %s UTC.", c.Score, tellAt, c.First.Format("2006-01-02 15:04"), c.Last.Format("2006-01-02 15:04"))

	line("\nWHO")
	for i, actor := range distinct(signals, func(s Signal) []string { return []string{s.Actor} }) {
		if i == 15 {
			line("  and more")
			break
		}
		mine := slices.DeleteFunc(slices.Clone(signals), func(s Signal) bool { return s.Actor != actor })
		text := "  " + short(actor)
		if accounts := distinct(mine, func(s Signal) []string { return []string{s.Account} }); len(accounts) > 0 {
			text += " in " + some(accounts, 5, clean)
		}
		if ips := distinct(mine, func(s Signal) []string { return []string{s.IP} }); len(ips) > 0 {
			text += ", from " + some(ips, 5, clean)
		}
		line("%s", text)
		for _, s := range mine {
			if len(s.Path) > 0 {
				chain := "    its credentials came from:"
				for _, hop := range s.Path {
					chain += fmt.Sprintf(" %s by %s (event %s);", clean(hop.Event), short(hop.Actor), clean(hop.EventID))
				}
				line("%s", strings.TrimSuffix(chain, ";"))
				break
			}
		}
	}

	// The same thing by the same identity from the same address, day after day, is one step.
	var steps []Signal
	at := map[[3]string]int{}
	for _, s := range signals {
		k := [3]string{s.Rule, s.Actor, s.IP}
		if i, ok := at[k]; ok {
			steps[i] = join(steps[i], s)
		} else {
			at[k] = len(steps)
			steps = append(steps, s)
		}
	}
	line("\nWHAT HAPPENED")
	for i, s := range steps {
		if i == maxLines {
			line("  and %d more steps", len(steps)-maxLines)
			break
		}
		text := fmt.Sprintf("  %s  %s: %s.", s.Time.Format("2006-01-02 15:04:05"), s.Tactic, s.Title)
		if len(s.Actions) > 0 {
			text += " " + some(s.Actions, 4, func(a string) string { return clean(a[strings.LastIndex(a, ":")+1:]) })
		}
		if s.Count > 1 {
			text += fmt.Sprintf(" ×%d", s.Count)
		}
		if s.Failed == s.Count {
			text += " (failed)"
		} else if s.Failed > 0 {
			text += fmt.Sprintf(" (%d failed)", s.Failed)
		}
		if s.Actor != "" {
			text += " by " + short(s.Actor)
		}
		if len(s.Targets) > 0 {
			text += " on " + some(s.Targets, 4, clean)
			if more := s.TargetCount - len(s.Targets); more > 0 {
				text += fmt.Sprintf(" (of %d)", s.TargetCount)
			}
		}
		switch {
		case s.Actor != "" && s.NewAction && s.NewIP:
			text += ". New for this identity, and so is the address"
		case s.Actor != "" && s.NewAction && len(s.Actions) > 0:
			text += ". New for this identity"
		case s.Actor != "" && s.NewIP:
			text += ". New address for this identity"
		case s.Routine():
			text += ". Usual for this identity"
		}
		if day := s.Last.Format(time.DateOnly); day != s.Time.Format(time.DateOnly) {
			text += ". Again until " + day
		}
		if s.EventID != "" {
			text += " [event " + clean(s.EventID) + "]"
		}
		line("%s", text)
	}

	if len(around) > 0 {
		line("\nEVERYTHING FROM THE NEW ADDRESSES AND KEYS, WITH A RULE OR NOT")
		for i, a := range around {
			if i == 25 {
				line("  and %d more kinds of call", len(around)-i)
				break
			}
			text := fmt.Sprintf("  %s ×%d", clean(a.Action), a.Count)
			if a.Failed > 0 {
				text += fmt.Sprintf(" (%d failed)", a.Failed)
			}
			line("%s", text)
		}
	}

	line("\nDO FIRST")
	step := 0
	do := func(format string, a ...any) { step++; line("  %d. "+format, append([]any{step}, a...)...) }
	made := distinct(slices.DeleteFunc(slices.Clone(signals), Signal.Routine), func(s Signal) []string { return s.Made })
	used := distinct(slices.DeleteFunc(slices.Clone(signals), Signal.Routine), func(s Signal) []string { return s.Keys })
	actions := 0
	for _, key := range slices.Compact(slices.Sorted(slices.Values(slices.Concat(used, made)))) {
		if keyID.MatchString(key) && actions < 10 {
			actions++
			owner := ""
			for _, s := range signals {
				if m := userARN.FindStringSubmatch(s.Actor); m != nil && slices.Contains(s.Keys, key) {
					owner = " --user-name " + m[1][strings.LastIndex(m[1], "/")+1:]
				}
			}
			do("Turn off the key %s: aws iam update-access-key --access-key-id %s --status Inactive%s", key, key, owner)
		}
	}
	for _, actor := range distinct(signals, func(s Signal) []string { return []string{s.Actor} }) {
		if m := roleARN.FindStringSubmatch(actor); m != nil && actions < 20 {
			actions++
			do("Revoke the sessions of %s (IAM console, Revoke sessions): turning off a key does not end them", short(actor))
		}
	}
	for _, machine := range distinct(signals, func(s Signal) []string { return []string{s.Machine} }) {
		do("Isolate the machine %s and keep its disk", clean(machine))
	}
	if things := slices.DeleteFunc(slices.Clone(made), func(m string) bool { return !strings.HasPrefix(m, "arn:") }); len(things) > 0 {
		do("Check what was created or changed, and delete what is not yours: %s", some(things, 10, short))
	}
	books := map[string]bool{}
	for _, s := range slices.SortedStableFunc(slices.Values(signals), func(a, b Signal) int { return cmp.Compare(b.Points(), a.Points()) }) {
		if s.Runbook != "" && !books[s.Rule] && len(books) < 5 {
			books[s.Rule] = true
			do("%s: %s", s.Title, s.Runbook)
		}
	}
	line("\nNames, addresses and targets come from the log, and whoever did this could choose some of them.")
	line("If this is expected: vigia close %s \"why\"", c.ID)

	// SNS takes up to 100 printable ASCII characters.
	return subject[:min(len(subject), 99)], b.String()
}
