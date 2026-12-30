package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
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
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	snstypes "github.com/aws/aws-sdk-go-v2/service/sns/types"
)

// Athena runs the queries, in a workgroup that says where the results go.
type Athena struct {
	Client    *athena.Client
	Workgroup string
}

// More rows than this do not fit in the memory of the function with everything else.
const maxRows = 200_000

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
			return nil, fmt.Errorf("more than %d rows: something is too wide", maxRows)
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

// State keeps everything that vigia knows. What it saw and the cases are in a DynamoDB table with the keys `pk`
// and `sk`; what is usual is a file in its bucket. Only one run at a time writes them.
type State struct {
	Client *dynamodb.Client
	Table  string
	S3     *s3.Client
	Bucket string
}

// Signals are needed for as long as a case waits. They stay a bit more, to look at.
const keepSignals = 90 * 24 * time.Hour

func text(s string) types.AttributeValue { return &types.AttributeValueMemberS{Value: s} }

func (d State) put(ctx context.Context, pk, sk string, value any, expires time.Time) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	item := map[string]types.AttributeValue{"pk": text(pk), "sk": text(sk), "data": text(string(data))}
	if !expires.IsZero() {
		item["expires"] = &types.AttributeValueMemberN{Value: strconv.FormatInt(expires.Unix(), 10)}
	}
	_, err = d.Client.PutItem(ctx, &dynamodb.PutItemInput{TableName: &d.Table, Item: item})
	return err
}

// all calls each with the data of every item of a partition.
func (d State) all(ctx context.Context, pk string, each func(data []byte) error) error {
	pages := dynamodb.NewQueryPaginator(d.Client, &dynamodb.QueryInput{TableName: &d.Table, ConsistentRead: aws.Bool(true),
		KeyConditionExpression:    aws.String("pk = :pk"),
		ExpressionAttributeValues: map[string]types.AttributeValue{":pk": text(pk)}})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return err
		}
		for _, item := range page.Items {
			data, _ := item["data"].(*types.AttributeValueMemberS)
			if data == nil {
				return fmt.Errorf("an item of %s has no data", pk)
			}
			if err := each([]byte(data.Value)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d State) Checked(ctx context.Context, name string) (c Checked, err error) {
	err = d.all(ctx, "checked#"+name, func(data []byte) error { return json.Unmarshal(data, &c) })
	return c, err
}

func (d State) SaveChecked(ctx context.Context, name string, c Checked) error {
	return d.put(ctx, "checked#"+name, "-", c, time.Time{})
}

const seenKey = "state/seen.json.gz"

func (d State) Seen(ctx context.Context) (*Seen, error) {
	got, err := d.S3.GetObject(ctx, &s3.GetObjectInput{Bucket: &d.Bucket, Key: aws.String(seenKey)})
	var none *s3types.NoSuchKey
	if errors.As(err, &none) {
		return &Seen{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer got.Body.Close()
	z, err := gzip.NewReader(got.Body)
	if err != nil {
		return nil, err
	}
	seen := &Seen{}
	return seen, json.NewDecoder(z).Decode(seen)
}

func (d State) SaveSeen(ctx context.Context, s *Seen) error {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if err := json.NewEncoder(z).Encode(s); err != nil {
		return err
	}
	if err := z.Close(); err != nil {
		return err
	}
	_, err := d.S3.PutObject(ctx, &s3.PutObjectInput{Bucket: &d.Bucket, Key: aws.String(seenKey), Body: bytes.NewReader(b.Bytes())})
	return err
}

func (d State) Signals(ctx context.Context, first, last time.Time) ([]Signal, error) {
	var signals []Signal
	for day := first; !day.After(last); day = day.AddDate(0, 0, 1) {
		if err := d.all(ctx, "signals#"+day.Format(time.DateOnly), func(data []byte) error {
			var s Signal
			err := json.Unmarshal(data, &s)
			signals = append(signals, s)
			return err
		}); err != nil {
			return nil, err
		}
	}
	return signals, nil
}

func (d State) SaveSignals(ctx context.Context, signals []Signal) error {
	for _, s := range signals {
		if err := d.put(ctx, "signals#"+s.Time.Format(time.DateOnly), s.ID, s, s.Time.Add(keepSignals)); err != nil {
			return err
		}
	}
	return nil
}

func (d State) Cases(ctx context.Context) ([]Case, error) {
	var cases []Case
	err := d.all(ctx, "cases", func(data []byte) error {
		var c Case
		err := json.Unmarshal(data, &c)
		cases = append(cases, c)
		return err
	})
	return cases, err
}

func (d State) SaveCase(ctx context.Context, c Case) error {
	return d.put(ctx, "cases", c.ID, c, c.Last.Add(keepSignals))
}

// SNS sends one message per case.
type SNS struct {
	Client *sns.Client
	Topic  string
}

func (s SNS) Notify(ctx context.Context, c Case, subject, body string) error {
	level, _, _ := strings.Cut(strings.TrimPrefix(subject, "["), "]")
	// SNS takes up to 256 KB. A story is far from it, but its pieces come from the log.
	body = strings.ToValidUTF8(body[:min(len(body), 200_000)], "")
	_, err := s.Client.Publish(ctx, &sns.PublishInput{TopicArn: &s.Topic, Subject: aws.String(ascii(subject)), Message: &body,
		// To subscribe to some cases only.
		MessageAttributes: map[string]snstypes.MessageAttributeValue{
			"severity": {DataType: aws.String("String"), StringValue: &level},
			"score":    {DataType: aws.String("Number"), StringValue: aws.String(strconv.Itoa(c.Score))}}})
	return err
}

func ascii(text string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, text)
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
