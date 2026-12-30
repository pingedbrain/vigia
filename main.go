// Command vigia looks for attacks in the tables that floe keeps in Iceberg. Its rules, written in SQL, give
// signals; it follows each identity to where it came from, puts the signals of one attack together, and tells
// the whole story once.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-lambda-go/lambda"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/athena"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sns"
)

const usage = `vigia rules
    list the rules

vigia hunt --tables cloudtrail=database.table[,dns=database.table] [--from 2027-01-01] [--to 2027-01-31] [--workgroup name] [--all]
    look for cases in past days and print them. It saves nothing and tells nobody. --all: the ones with few points too

vigia test --table database.table [--from 2027-01-01] [--to 2027-01-31] [--workgroup name] [--print] <rule or file.sql>
    run one rule over past days and print its signals. --print: the query, without running it

vigia cases --state table                   list the cases of an installed vigia
vigia case  --state table <id>              the story of one
vigia close --state table <id> "why"        its signals do not count any more

`

func main() {
	var err error
	switch {
	case os.Getenv("AWS_LAMBDA_RUNTIME_API") != "":
		lambda.Start(handle)
	case len(os.Args) > 1 && os.Args[1] == "rules":
		err = list()
	case len(os.Args) > 1 && os.Args[1] == "test":
		err = test(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "hunt":
		err = hunt(os.Args[2:])
	case len(os.Args) > 1 && slices.Contains([]string{"cases", "case", "close"}, os.Args[1]):
		err = installed(os.Args[1], os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// ParseTables reads "cloudtrail=floe.cloudtrail,dns=floe_dns.dns".
func ParseTables(text string) (map[string]string, error) {
	tables := map[string]string{}
	for _, pair := range strings.Split(text, ",") {
		source, table, _ := strings.Cut(strings.TrimSpace(pair), "=")
		if !slices.Contains(sources, source) {
			return nil, fmt.Errorf("%q is not a source: use one of %s", source, strings.Join(sources, ", "))
		}
		if _, err := QuotedTable(table, ""); err != nil {
			return nil, err
		}
		tables[source] = table
	}
	return tables, nil
}

// Choose puts your rules over the ones that come with vigia, by name, and takes the disabled ones out.
func Choose(builtin, own []Rule, disabled []string) ([]Rule, error) {
	rules := map[string]Rule{}
	for _, r := range append(slices.Clone(builtin), own...) {
		rules[r.ID] = r
	}
	for _, id := range disabled {
		if _, ok := rules[id]; !ok {
			return nil, fmt.Errorf("there is no rule %q to disable", id)
		}
		delete(rules, id)
	}
	var chosen []Rule
	for _, id := range slices.Sorted(maps.Keys(rules)) {
		chosen = append(chosen, rules[id])
	}
	return chosen, nil
}

func handle(ctx context.Context) error {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return err
	}
	tables, err := ParseTables(os.Getenv("VIGIA_TABLES"))
	if err != nil {
		return err
	}
	rules, err := LoadRules(builtin, "rules")
	if err != nil {
		return err
	}
	own, err := S3Rules(ctx, s3.NewFromConfig(cfg), os.Getenv("VIGIA_BUCKET"), "rules/")
	if err != nil {
		return err
	}
	disabled := strings.FieldsFunc(os.Getenv("VIGIA_DISABLED_RULES"), func(r rune) bool { return r == ',' })
	if rules, err = Choose(rules, own, disabled); err != nil {
		return err
	}
	mutes, err := ParseMutes(os.Getenv("VIGIA_MUTE"))
	if err != nil {
		return err
	}
	bucket, now := s3.NewFromConfig(cfg), time.Now().UTC()
	engine := Engine{
		Rules: rules, Mutes: mutes, Tables: tables, From: now.AddDate(0, 0, -7), To: now, Now: time.Now,
		Querier:  Athena{Client: athena.NewFromConfig(cfg), Workgroup: os.Getenv("VIGIA_WORKGROUP")},
		Store:    State{Client: dynamodb.NewFromConfig(cfg), Table: os.Getenv("VIGIA_STATE_TABLE"), S3: bucket, Bucket: os.Getenv("VIGIA_BUCKET")},
		Notifier: SNS{Client: sns.NewFromConfig(cfg), Topic: os.Getenv("VIGIA_TOPIC_ARN")},
	}
	return engine.Run(ctx)
}

// ParseMutes reads "rule@identity" pairs, one per line: "access-key-created@arn:aws:iam::*:role/terraform".
func ParseMutes(text string) ([]Mute, error) {
	var mutes []Mute
	for _, line := range strings.Fields(text) {
		rule, actor, ok := strings.Cut(line, "@")
		if _, err := path.Match(actor, ""); !ok || rule == "" || actor == "" || err != nil {
			return nil, fmt.Errorf("mute %q must be rule@identity", line)
		}
		mutes = append(mutes, Mute{rule, actor})
	}
	return mutes, nil
}

func list() error {
	rules, err := LoadRules(builtin, "rules")
	for _, r := range rules {
		fmt.Printf("%-30s %-9s %-21s %-11s %s\n", r.ID, r.Severity, r.Tactic, r.Source, r.Title)
	}
	return err
}

func test(args []string) error {
	flags := flag.NewFlagSet("test", flag.ExitOnError)
	today := time.Now().UTC().Format(time.DateOnly)
	table := flags.String("table", "", "table to read, as database.table")
	workgroup := flags.String("workgroup", "primary", "Athena workgroup")
	from := flags.String("from", today, "first UTC day")
	to := flags.String("to", today, "last UTC day")
	printOnly := flags.Bool("print", false, "print the query and stop")
	flags.Parse(args)
	if flags.NArg() != 1 || *table == "" {
		return fmt.Errorf("vigia test --table database.table [--from 2027-01-01] [--to 2027-01-31] <rule or file.sql>")
	}
	rule, err := oneRule(flags.Arg(0))
	if err != nil {
		return err
	}
	days, err := daysBetween(*from, *to)
	if err != nil {
		return err
	}
	name, err := QuotedTable(*table, "")
	if err != nil {
		return err
	}
	var sql string
	if rule.IsCondition() {
		sql, err = ConditionsQuery([]Rule{rule}, name, days)
	} else {
		sql, err = rule.Query(name, days)
	}
	if err != nil {
		return err
	}
	if *printOnly {
		fmt.Println(sql)
		return nil
	}
	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return err
	}
	rows, err := Athena{Client: athena.NewFromConfig(cfg), Workgroup: *workgroup}.Query(ctx, sql)
	if err != nil {
		return err
	}
	for _, row := range rows {
		s, err := NewSignal(rule, row)
		if err != nil {
			return err
		}
		fmt.Printf("%s  ×%d  %s  %s  %s  %s\n", s.Time.Format(time.DateTime), s.Count, short(s.Actor), clean(s.IP), some(s.Actions, 5, clean), some(s.Targets, 5, clean))
	}
	fmt.Printf("%d signals\n", len(rows))
	return nil
}

// Printer writes the stories instead of sending them.
type Printer struct{ told int }

func (p *Printer) Notify(_ context.Context, _ Case, _, body string) error {
	p.told++
	fmt.Println(strings.Repeat("=", 100) + "\n" + body)
	return nil
}

func hunt(args []string) error {
	flags := flag.NewFlagSet("hunt", flag.ExitOnError)
	now := time.Now().UTC()
	tablesText := flags.String("tables", "", "tables to read, as source=database.table, with commas")
	workgroup := flags.String("workgroup", "primary", "Athena workgroup")
	fromText := flags.String("from", now.AddDate(0, 0, -7).Format(time.DateOnly), "first UTC day")
	toText := flags.String("to", now.Format(time.DateOnly), "last UTC day")
	all := flags.Bool("all", false, "print the cases with few points too")
	flags.Parse(args)
	tables, err := ParseTables(*tablesText)
	if err != nil {
		return err
	}
	from, err := time.Parse(time.DateOnly, *fromText)
	if err != nil {
		return err
	}
	to, err := time.Parse(time.DateOnly, *toText)
	if err != nil {
		return err
	}
	if to.Before(from) || to.Sub(from) > caseDays*24*time.Hour {
		return fmt.Errorf("--from %s --to %s must be between 1 and %d days", *fromText, *toText, caseDays+1)
	}
	rules, err := LoadRules(builtin, "rules")
	if err != nil {
		return err
	}
	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return err
	}
	slog.SetLogLoggerLevel(slog.LevelWarn)
	store, printer := &Memory{}, &Printer{}
	engine := Engine{Rules: rules, Tables: tables, From: from, To: to.Add(24*time.Hour - time.Second), Now: time.Now,
		Querier: Athena{Client: athena.NewFromConfig(cfg), Workgroup: *workgroup}, Store: store, Notifier: printer}
	if err := engine.Run(ctx); err != nil {
		return err
	}
	if *all {
		for _, c := range store.cases {
			if c.ToldAt.IsZero() {
				_, body := Story(c, store.of(c), nil)
				printer.Notify(ctx, c, "", body)
			}
		}
	}
	fmt.Printf("%d signals, %d groups, %d cases with %d points or more\n", len(store.signals), len(store.cases), count100(store.cases), tellAt)
	return nil
}

func count100(cases map[string]Case) (n int) {
	for _, c := range cases {
		if c.Score >= tellAt {
			n++
		}
	}
	return n
}

// Memory is a store for one run.
type Memory struct {
	checked map[string]Checked
	seen    Seen
	signals map[string]Signal
	cases   map[string]Case
}

func (m *Memory) Checked(_ context.Context, name string) (Checked, error) {
	return m.checked[name], nil
}
func (m *Memory) SaveChecked(_ context.Context, name string, c Checked) error {
	if m.checked == nil {
		m.checked = map[string]Checked{}
	}
	m.checked[name] = c
	return nil
}
func (m *Memory) Seen(context.Context) (*Seen, error)       { return &m.seen, nil }
func (m *Memory) SaveSeen(_ context.Context, s *Seen) error { m.seen = *s; return nil }
func (m *Memory) Signals(_ context.Context, first, last time.Time) ([]Signal, error) {
	var signals []Signal
	for _, id := range slices.Sorted(maps.Keys(m.signals)) {
		if s := m.signals[id]; !s.Time.Before(first.Truncate(24*time.Hour)) && !s.Time.After(last) {
			signals = append(signals, s)
		}
	}
	return signals, nil
}
func (m *Memory) SaveSignals(_ context.Context, signals []Signal) error {
	if m.signals == nil {
		m.signals = map[string]Signal{}
	}
	for _, s := range signals {
		m.signals[s.ID] = s
	}
	return nil
}
func (m *Memory) Cases(context.Context) ([]Case, error) {
	return slices.Collect(maps.Values(m.cases)), nil
}
func (m *Memory) SaveCase(_ context.Context, c Case) error {
	if m.cases == nil {
		m.cases = map[string]Case{}
	}
	m.cases[c.ID] = c
	return nil
}

func (m *Memory) of(c Case) (signals []Signal) {
	for _, id := range c.Signals {
		signals = append(signals, m.signals[id])
	}
	return signals
}

// installed looks at the cases of a vigia that is running, and closes them.
func installed(command string, args []string) error {
	flags := flag.NewFlagSet(command, flag.ExitOnError)
	table := flags.String("state", "", "the DynamoDB table of vigia: the output state_table of Terraform")
	flags.Parse(args)
	if *table == "" || (command == "case" && flags.NArg() != 1) || (command == "close" && flags.NArg() != 2) {
		return fmt.Errorf("see vigia without arguments for how to use %s", command)
	}
	ctx := context.Background()
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return err
	}
	state := State{Client: dynamodb.NewFromConfig(cfg), Table: *table}
	cases, err := state.Cases(ctx)
	if err != nil {
		return err
	}
	if command == "cases" {
		slices.SortFunc(cases, func(a, b Case) int { return b.Score - a.Score })
		for _, c := range cases {
			if c.Status != "merged" {
				fmt.Printf("%s  %-6s %4d  %s  %s\n", c.ID, c.Status, c.Score, c.Last.Format(time.DateOnly), c.Summary)
			}
		}
		return nil
	}
	i := slices.IndexFunc(cases, func(c Case) bool { return c.ID == flags.Arg(0) })
	if i < 0 {
		return fmt.Errorf("there is no case %q", flags.Arg(0))
	}
	c := cases[i]
	if c.Status == "merged" {
		return fmt.Errorf("case %s is now a part of case %s", c.ID, c.Into)
	}
	if command == "close" {
		c.Status, c.Reason = "closed", flags.Arg(1)
		return state.SaveCase(ctx, c)
	}
	all, err := state.Signals(ctx, c.First, c.Last)
	if err != nil {
		return err
	}
	signals := slices.DeleteFunc(all, func(s Signal) bool { return !slices.Contains(c.Signals, s.ID) })
	if len(signals) == 0 {
		return fmt.Errorf("the signals of case %s are not kept any more", c.ID)
	}
	slices.SortFunc(signals, func(a, b Signal) int { return a.Time.Compare(b.Time) })
	_, body := Story(c, signals, nil)
	fmt.Print(body)
	return nil
}

func oneRule(name string) (Rule, error) {
	if id, ok := strings.CutSuffix(filepath.Base(name), ".sql"); ok {
		text, err := os.ReadFile(name)
		if err != nil {
			return Rule{}, err
		}
		return ParseRule(id, string(text))
	}
	rules, err := LoadRules(builtin, "rules")
	for _, r := range rules {
		if r.ID == name {
			return r, nil
		}
	}
	if err == nil {
		err = fmt.Errorf("there is no rule %q: see vigia rules", name)
	}
	return Rule{}, err
}

func daysBetween(from, to string) ([]string, error) {
	day, err := time.Parse(time.DateOnly, from)
	if err != nil {
		return nil, err
	}
	last, err := time.Parse(time.DateOnly, to)
	if err != nil {
		return nil, err
	}
	var days []string
	for ; !day.After(last); day = day.AddDate(0, 0, 1) {
		days = append(days, day.Format(time.DateOnly))
	}
	if len(days) == 0 || len(days) > 366 {
		return nil, fmt.Errorf("--from %s --to %s must be between 1 and 366 days", from, to)
	}
	return days, nil
}
