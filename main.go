// Command vigia runs detection rules, written in SQL, over the tables that floe keeps in Iceberg, and tells
// each finding once.
package main

import (
	"context"
	"flag"
	"fmt"
	"maps"
	"os"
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

const usage = `vigia rules                                 list the rules
vigia test [flags] <rule or file.sql>       run one rule over past days and print what it finds; tells nobody
    --table database.table  --from 2027-01-01  --to 2027-01-31  --workgroup name  --print (the query, without running it)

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
	engine := Engine{
		Rules: rules, Tables: tables, Lookback: 7, Now: time.Now,
		Querier:  Athena{Client: athena.NewFromConfig(cfg), Workgroup: os.Getenv("VIGIA_WORKGROUP")},
		Store:    Dynamo{Client: dynamodb.NewFromConfig(cfg), Table: os.Getenv("VIGIA_STATE_TABLE")},
		Notifier: SNS{Client: sns.NewFromConfig(cfg), Topic: os.Getenv("VIGIA_TOPIC_ARN")},
	}
	return engine.Run(ctx)
}

func list() error {
	rules, err := LoadRules(builtin, "rules")
	for _, r := range rules {
		fmt.Printf("%-28s %-9s %-11s %s\n", r.ID, r.Severity, r.Source, r.Title)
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
	sql, err := rule.Query(name, days)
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
		if _, err := rule.FindingID(row); err != nil {
			return err
		}
		for _, name := range slices.Sorted(maps.Keys(row)) {
			fmt.Printf("%s=%q ", name, row[name])
		}
		fmt.Println()
	}
	fmt.Printf("%d findings\n", len(rows))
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
