package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing/fstest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/athena"
	athenatypes "github.com/aws/aws-sdk-go-v2/service/athena/types"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	snstypes "github.com/aws/aws-sdk-go-v2/service/sns/types"
)

// Athena runs the queries, in a workgroup that says where the results go.
type Athena struct {
	Client    *athena.Client
	Workgroup string
}

// A rule with more findings than this says nothing useful, and would fill the table of findings.
const maxRows = 5000

func (a Athena) Query(ctx context.Context, sql string) ([]Row, error) {
	start, err := a.Client.StartQueryExecution(ctx, &athena.StartQueryExecutionInput{
		QueryString: &sql, WorkGroup: &a.Workgroup})
	if err != nil {
		return nil, err
	}
	id := start.QueryExecutionId
	for wait := 300 * time.Millisecond; ; wait = min(wait*2, 3*time.Second) {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("query %s: %w", *id, ctx.Err())
		case <-time.After(wait):
		}
		got, err := a.Client.GetQueryExecution(ctx, &athena.GetQueryExecutionInput{QueryExecutionId: id})
		if err != nil {
			return nil, err
		}
		status := got.QueryExecution.Status
		if status.State == athenatypes.QueryExecutionStateSucceeded {
			break
		}
		if status.State == athenatypes.QueryExecutionStateFailed || status.State == athenatypes.QueryExecutionStateCancelled {
			return nil, fmt.Errorf("query %s %s: %s", *id, status.State, aws.ToString(status.StateChangeReason))
		}
	}
	var rows []Row
	pages := athena.NewGetQueryResultsPaginator(a.Client, &athena.GetQueryResultsInput{QueryExecutionId: id})
	header := true
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		columns := page.ResultSet.ResultSetMetadata.ColumnInfo
		for _, data := range page.ResultSet.Rows {
			// The first row has the names of the columns.
			if header {
				header = false
				continue
			}
			row := Row{}
			for i, value := range data.Data {
				if value.VarCharValue != nil {
					row[*columns[i].Name] = *value.VarCharValue
				}
			}
			rows = append(rows, row)
		}
		if len(rows) > maxRows {
			return nil, fmt.Errorf("more than %d findings: the rule is too wide", maxRows)
		}
	}
	return rows, nil
}

var tableFormat = regexp.MustCompile(`^[a-z0-9_]+\.[a-z0-9_]+$`)

// QuotedTable takes "database.table".
func QuotedTable(table, suffix string) (string, error) {
	if !tableFormat.MatchString(table) {
		return "", fmt.Errorf("table %q must be database.table, with a-z, 0-9 and _", table)
	}
	database, name, _ := strings.Cut(table, ".")
	return fmt.Sprintf(`"%s"."%s%s"`, database, name, suffix), nil
}

// Days reads the metadata of the table, not its rows.
func (a Athena) Days(ctx context.Context, table string) (map[string]int64, error) {
	name, err := QuotedTable(table, "$partitions")
	if err != nil {
		return nil, err
	}
	rows, err := a.Query(ctx, "SELECT cast(partition.event_day AS varchar) AS day, sum(record_count) AS n FROM "+name+" GROUP BY 1")
	if err != nil {
		return nil, err
	}
	days := map[string]int64{}
	for _, row := range rows {
		if days[row["day"]], err = strconv.ParseInt(row["n"], 10, 64); err != nil {
			return nil, err
		}
	}
	return days, nil
}

// Dynamo keeps what each rule has checked and the findings, in one table with the key `id`.
type Dynamo struct {
	Client *dynamodb.Client
	Table  string
}

func text(s string) types.AttributeValue { return &types.AttributeValueMemberS{Value: s} }

func getText(v types.AttributeValue) string {
	s, _ := v.(*types.AttributeValueMemberS)
	if s == nil {
		return ""
	}
	return s.Value
}

func key(id string) map[string]types.AttributeValue {
	return map[string]types.AttributeValue{"id": text(id)}
}

func (d Dynamo) Checked(ctx context.Context, rule string) (Checked, error) {
	got, err := d.Client.GetItem(ctx, &dynamodb.GetItemInput{TableName: &d.Table, Key: key("checked#" + rule), ConsistentRead: aws.Bool(true)})
	if err != nil {
		return Checked{}, err
	}
	c := Checked{Version: getText(got.Item["version"]), Rows: map[string]int64{}}
	if rows, ok := got.Item["rows"].(*types.AttributeValueMemberM); ok {
		for day, v := range rows.Value {
			n, _ := v.(*types.AttributeValueMemberN)
			if n == nil {
				return Checked{}, fmt.Errorf("checked#%s has a count that is not a number", rule)
			}
			if c.Rows[day], err = strconv.ParseInt(n.Value, 10, 64); err != nil {
				return Checked{}, err
			}
		}
	}
	return c, nil
}

func (d Dynamo) SaveChecked(ctx context.Context, rule string, c Checked) error {
	rows := map[string]types.AttributeValue{}
	for day, n := range c.Rows {
		rows[day] = &types.AttributeValueMemberN{Value: strconv.FormatInt(n, 10)}
	}
	item := key("checked#" + rule)
	item["version"] = text(c.Version)
	item["rows"] = &types.AttributeValueMemberM{Value: rows}
	_, err := d.Client.PutItem(ctx, &dynamodb.PutItemInput{TableName: &d.Table, Item: item})
	return err
}

func (d Dynamo) Record(ctx context.Context, f Finding) (bool, error) {
	row := map[string]types.AttributeValue{}
	for name, value := range f.Row {
		row[name] = text(value)
	}
	item := key("finding#" + f.ID)
	item["rule"] = text(f.Rule.ID)
	item["title"] = text(f.Rule.Title)
	item["severity"] = text(f.Rule.Severity)
	item["found_at"] = text(f.Time.Format(time.RFC3339))
	item["row"] = &types.AttributeValueMemberM{Value: row}
	_, err := d.Client.PutItem(ctx, &dynamodb.PutItemInput{TableName: &d.Table, Item: item,
		ConditionExpression:                 aws.String("attribute_not_exists(id)"),
		ReturnValuesOnConditionCheckFailure: types.ReturnValuesOnConditionCheckFailureAllOld})
	var exists *types.ConditionalCheckFailedException
	if errors.As(err, &exists) {
		// Already there. Not told yet if an earlier run stopped halfway.
		_, told := exists.Item["notified_at"]
		return !told, nil
	}
	return err == nil, err
}

func (d Dynamo) Notified(ctx context.Context, f Finding) error {
	_, err := d.Client.UpdateItem(ctx, &dynamodb.UpdateItemInput{TableName: &d.Table, Key: key("finding#" + f.ID),
		UpdateExpression:          aws.String("SET notified_at = :t"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":t": text(f.Time.Format(time.RFC3339))}})
	return err
}

// SNS sends one message per rule and run.
type SNS struct {
	Client *sns.Client
	Topic  string
}

// Findings written out in a message. The others are in the table of findings.
const inMessage = 10

func Message(rule Rule, findings []Finding) (subject, body string) {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nSeverity: %s\nNew findings: %d\n", rule.Title, rule.Severity, len(findings))
	for i, f := range findings {
		if i == inMessage {
			fmt.Fprintf(&b, "\nAnd %d more, in the table of findings.\n", len(findings)-inMessage)
			break
		}
		b.WriteString("\n")
		for _, name := range slices.Sorted(maps.Keys(f.Row)) {
			value := []rune(f.Row[name])
			if len(value) > 500 {
				value = append(value[:500], '…')
			}
			fmt.Fprintf(&b, "  %s: %s\n", name, string(value))
		}
	}
	if rule.Runbook != "" {
		fmt.Fprintf(&b, "\nWhat to do: %s\n", rule.Runbook)
	}
	fmt.Fprintf(&b, "\nRule: %s\n", rule.ID)

	// SNS takes up to 100 printable ASCII characters.
	subject = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, fmt.Sprintf("[%s] %s (%d)", rule.Severity, rule.Title, len(findings)))
	return subject[:min(len(subject), 99)], b.String()
}

func (s SNS) Notify(ctx context.Context, rule Rule, findings []Finding) error {
	subject, body := Message(rule, findings)
	attribute := func(v string) snstypes.MessageAttributeValue {
		return snstypes.MessageAttributeValue{DataType: aws.String("String"), StringValue: &v}
	}
	_, err := s.Client.Publish(ctx, &sns.PublishInput{TopicArn: &s.Topic, Subject: &subject, Message: &body,
		// To subscribe to some severities or rules only.
		MessageAttributes: map[string]snstypes.MessageAttributeValue{
			"severity": attribute(rule.Severity), "rule": attribute(rule.ID)}})
	return err
}

// S3Rules reads the .sql files under a prefix that ends with "/".
func S3Rules(ctx context.Context, client *s3.Client, bucket, prefix string) ([]Rule, error) {
	files := fstest.MapFS{}
	pages := s3.NewListObjectsV2Paginator(client, &s3.ListObjectsV2Input{Bucket: &bucket, Prefix: &prefix})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, o := range page.Contents {
			got, err := client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: o.Key})
			if err != nil {
				return nil, err
			}
			data, err := io.ReadAll(got.Body)
			got.Body.Close()
			if err != nil {
				return nil, err
			}
			files[strings.TrimPrefix(*o.Key, prefix)] = &fstest.MapFile{Data: data}
		}
	}
	return LoadRules(files, ".")
}
