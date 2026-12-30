package main

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

//go:embed rules/*.sql
var builtin embed.FS

// Rule is a SQL query over one of floe's tables. Every row it returns is a finding.
type Rule struct {
	ID, Title, Severity, Runbook string
	// Source is the table that the rule reads, by the name that floe gives it: "cloudtrail".
	Source string
	// Key has the columns that tell one finding from another. Empty: every column but `value`.
	Key []string
	SQL string
}

var (
	severities = []string{"low", "medium", "high", "critical"}
	sources    = []string{"cloudtrail", "guardduty", "vpcflow", "alb", "waf", "dns", "s3access"}
	header     = regexp.MustCompile(`^-- (\w+): (.+)$`)
	idFormat   = regexp.MustCompile(`^[a-z0-9-]+$`)
)

// ParseRule reads a rule from the text of its file: a header of `-- name: value` lines and the query.
func ParseRule(id, text string) (Rule, error) {
	r := Rule{ID: id}
	fail := func(format string, a ...any) (Rule, error) {
		return Rule{}, fmt.Errorf("rule %s: "+format, append([]any{id}, a...)...)
	}
	if !idFormat.MatchString(id) {
		return fail("its name can only have a-z, 0-9 and -")
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for len(lines) > 0 {
		m := header.FindStringSubmatch(lines[0])
		if m == nil {
			break
		}
		value := strings.TrimSpace(m[2])
		switch m[1] {
		case "title":
			r.Title = value
		case "severity":
			r.Severity = value
		case "source":
			r.Source = value
		case "runbook":
			r.Runbook = value
		case "key":
			for _, k := range strings.Split(value, ",") {
				r.Key = append(r.Key, strings.TrimSpace(k))
			}
		default:
			return fail("unknown header %q", m[1])
		}
		lines = lines[1:]
	}
	r.SQL = strings.TrimSuffix(strings.TrimSpace(strings.Join(lines, "\n")), ";")
	switch {
	case r.Title == "":
		return fail("no title")
	case !slices.Contains(severities, r.Severity):
		return fail("severity must be one of %s", strings.Join(severities, ", "))
	case !slices.Contains(sources, r.Source):
		return fail("source must be one of %s", strings.Join(sources, ", "))
	case r.SQL == "":
		return fail("no query")
	}
	return r, nil
}

// LoadRules reads every .sql file of a folder.
func LoadRules(files fs.FS, dir string) ([]Rule, error) {
	names, err := fs.Glob(files, path.Join(dir, "*.sql"))
	if err != nil {
		return nil, err
	}
	var rules []Rule
	for _, name := range names {
		text, err := fs.ReadFile(files, name)
		if err != nil {
			return nil, err
		}
		r, err := ParseRule(strings.TrimSuffix(path.Base(name), ".sql"), string(text))
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	return rules, nil
}

// Query is the rule over some whole UTC days of the table. The rule sees them as a table with the name of
// its source.
func (r Rule) Query(table string, days []string) (string, error) {
	var ranges []string
	for _, day := range days {
		start, err := time.Parse(time.DateOnly, day)
		if err != nil {
			return "", err
		}
		end := start.AddDate(0, 0, 1).Format(time.DateOnly)
		ranges = append(ranges, fmt.Sprintf("(event_time >= timestamp '%s 00:00:00' AND event_time < timestamp '%s 00:00:00')", day, end))
	}
	// The line break keeps a comment at the end of the rule from taking the parenthesis.
	return fmt.Sprintf("WITH %s AS (SELECT * FROM %s WHERE %s)\nSELECT * FROM (\n%s\n)",
		r.Source, table, strings.Join(ranges, " OR "), r.SQL), nil
}

// Version changes when the rule finds different things: then it checks the last days again.
func (r Rule) Version() string {
	sum := sha256.Sum256([]byte(r.SQL + "\x00" + strings.Join(r.Key, ",")))
	return hex.EncodeToString(sum[:8])
}

// Row is a finding as the query gave it. NULL is not there.
type Row map[string]string

// FindingID is the same for the same finding in every run.
func (r Rule) FindingID(row Row) (string, error) {
	key := map[string]string{}
	if len(r.Key) == 0 {
		for name, value := range row {
			if name != "value" {
				key[name] = value
			}
		}
	}
	for _, name := range r.Key {
		value, ok := row[name]
		if !ok {
			return "", fmt.Errorf("rule %s: a finding without its key column %q", r.ID, name)
		}
		key[name] = value
	}
	// A map is written with its keys in order.
	text, err := json.Marshal(key)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(text)
	return r.ID + "#" + hex.EncodeToString(sum[:16]), nil
}
