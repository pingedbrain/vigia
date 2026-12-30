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

// Rule turns rows of one of floe's tables into signals. It has one of two forms:
//
//   - A condition, that starts with WHERE. Every row that fits is an event of the signal. All the
//     conditions over a table run in one query, so one more rule reads nothing more.
//   - A whole query, for what has to be counted. Every row that it returns is a signal.
type Rule struct {
	ID, Title, Severity, Tactic, Runbook string
	// Source is the table that the rule reads, by the name that floe gives it: "cloudtrail".
	Source string
	// FirstTime: only when the identity never did this before, or comes from an address that is new for it.
	FirstTime bool
	// Key has the columns that tell one signal of a query from another. Empty: every column that is not in `volatile`.
	Key []string
	SQL string
}

// Columns of a query that may be different the next time that the same day is checked.
var volatile = []string{"count", "value", "time", "last", "event_id"}

// What a rule adds to the score of its case. A case is told at 100.
var points = map[string]int{"low": 10, "medium": 25, "high": 50, "critical": 100}

var (
	sources = []string{"cloudtrail", "guardduty", "vpcflow", "alb", "waf", "dns", "s3access"}
	// The tactics of MITRE ATT&CK, in the order of an attack.
	tactics = []string{"initial-access", "execution", "persistence", "privilege-escalation", "defense-evasion",
		"credential-access", "discovery", "lateral-movement", "collection", "command-and-control", "exfiltration", "impact"}
	header   = regexp.MustCompile(`^-- ([\w-]+): (.+)$`)
	idFormat = regexp.MustCompile(`^[a-z0-9-]+$`)
)

// ParseRule reads a rule from the text of its file: a header of `-- name: value` lines and the SQL.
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
		case "tactic":
			r.Tactic = value
		case "source":
			r.Source = value
		case "runbook":
			r.Runbook = value
		case "only":
			if value != "first-time" {
				return fail("only can be first-time")
			}
			r.FirstTime = true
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
	case points[r.Severity] == 0:
		return fail("severity must be low, medium, high or critical")
	case !slices.Contains(tactics, r.Tactic):
		return fail("tactic must be one of %s", strings.Join(tactics, ", "))
	case !slices.Contains(sources, r.Source):
		return fail("source must be one of %s", strings.Join(sources, ", "))
	case r.SQL == "":
		return fail("no query")
	case r.IsCondition() && r.Source != "cloudtrail":
		return fail("only rules over cloudtrail can be a condition: write the whole query")
	}
	return r, nil
}

// IsCondition says which of the two forms the rule has.
func (r Rule) IsCondition() bool {
	return len(r.SQL) > 6 && strings.EqualFold(r.SQL[:5], "where") && strings.ContainsAny(r.SQL[5:6], " \n\t")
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

// Version changes when the rules find different things: then the last days are checked again.
func Version(rules ...Rule) string {
	h := sha256.New()
	for _, r := range rules {
		fmt.Fprintf(h, "%s\x00%s\x00%s\x00%v\x00", r.ID, r.SQL, strings.Join(r.Key, ","), r.FirstTime)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// rowID is the same for the same row of a query in every run.
func (r Rule) rowID(row Row) (string, error) {
	key := map[string]string{}
	if len(r.Key) == 0 {
		for name, value := range row {
			if !slices.Contains(volatile, name) {
				key[name] = value
			}
		}
	}
	for _, name := range r.Key {
		value, ok := row[name]
		if !ok {
			return "", fmt.Errorf("rule %s: a row without its key column %q", r.ID, name)
		}
		key[name] = value
	}
	return hash(r.ID, key), nil
}

func hash(id string, key map[string]string) string {
	text, _ := json.Marshal(key) // A map is written with its keys in order.
	sum := sha256.Sum256(text)
	return id + "#" + hex.EncodeToString(sum[:12])
}

// overDays is the condition for some whole UTC days.
func overDays(days []string) (string, error) {
	var ranges []string
	for i := 0; i < len(days); {
		start, err := time.Parse(time.DateOnly, days[i])
		if err != nil {
			return "", err
		}
		// Days in a row become one range.
		end := start.AddDate(0, 0, 1)
		for i++; i < len(days) && days[i] == end.Format(time.DateOnly); i++ {
			end = end.AddDate(0, 0, 1)
		}
		ranges = append(ranges, fmt.Sprintf("(event_time >= timestamp '%s 00:00:00' AND event_time < timestamp '%s 00:00:00')",
			start.Format(time.DateOnly), end.Format(time.DateOnly)))
	}
	if len(ranges) == 0 {
		return "", fmt.Errorf("no days to read")
	}
	return "(" + strings.Join(ranges, " OR ") + ")", nil
}

// view is what a rule sees under the name of its source. For cloudtrail it has two more columns:
//
//	ok     the call worked
//	actor  who did it, with one name for all the sessions of a role. People that come in through IAM
//	       Identity Center share the role, so for them the name of the person goes along.
//
// Calls that AWS services make on their own are left out.
func view(source, table string, days []string) (string, error) {
	when, err := overDays(days)
	if err != nil {
		return "", err
	}
	if source != "cloudtrail" {
		return fmt.Sprintf("%s AS (SELECT * FROM %s WHERE %s)", source, table, when), nil
	}
	return fmt.Sprintf(`cloudtrail AS (
  SELECT *, error_code IS NULL AS ok,
         CASE WHEN user_identity.type = 'AssumedRole' AND user_identity.session_context.session_issuer.arn LIKE '%%/AWSReservedSSO_%%'
              THEN user_identity.session_context.session_issuer.arn || '/' || element_at(split(user_identity.arn, '/'), -1)
              WHEN user_identity.type = 'AssumedRole'
              THEN coalesce(user_identity.session_context.session_issuer.arn, user_identity.arn, user_identity.principal_id)
              ELSE coalesce(user_identity.arn, user_identity.principal_id, user_identity.user_name, user_identity.invoked_by) END AS actor
  FROM %s
  WHERE %s AND coalesce(user_identity.type, '-') <> 'AWSService')`, table, when), nil
}

// Query is a rule that is a whole query, over some days.
func (r Rule) Query(table string, days []string) (string, error) {
	v, err := view(r.Source, table, days)
	if err != nil {
		return "", err
	}
	// The line break keeps a comment at the end of the rule from taking the parenthesis.
	return fmt.Sprintf("WITH %s\nSELECT * FROM (\n%s\n)", v, r.SQL), nil
}

// The parameter that names what a call acted on. The first one that is there.
var targetPaths = []string{"$.userName", "$.UserName", "$.roleName", "$.groupName", "$.secretId", "$.trailName", "$.functionName", "$.bucketName",
	"$.keyId", "$.detectorId", "$.instanceId", "$.target", "$.groupId", "$.imageId", "$.snapshotId",
	"$.dBSnapshotIdentifier", "$.dBClusterSnapshotIdentifier", "$.dBInstanceIdentifier", "$.dBClusterIdentifier",
	"$.policyName", "$.policyArn", "$.modelId", "$.instancesSet.items[0].instanceId", "$.instanceType",
	"$.ModifySecurityGroupRulesRequest.GroupId", "$.servicePrincipal", "$.resolverQueryLogConfigId", "$.serialNumber",
	"$.principalId", "$.logGroupName", "$.name"}

// ConditionsQuery runs many conditions in one read of the table. A row of the result is what one identity did
// from one address in one day, for one rule.
func ConditionsQuery(rules []Rule, table string, days []string) (string, error) {
	v, err := view("cloudtrail", table, days)
	if err != nil {
		return "", err
	}
	var matches, paths []string
	for _, r := range rules {
		matches = append(matches, fmt.Sprintf("IF(\n%s\n, '%s')", r.SQL[5:], r.ID))
	}
	for _, p := range targetPaths {
		paths = append(paths, "json_extract_scalar(p, '"+p+"')")
	}
	some := func(expression string) string {
		return fmt.Sprintf("json_format(cast(slice(array_sort(array_agg(DISTINCT %[1]s) FILTER (WHERE %[1]s IS NOT NULL)), 1, 20) AS json))", expression)
	}
	return fmt.Sprintf(`WITH %s,
matched AS (
  SELECT rule, c.*, try(json_parse(request_parameters)) AS p, try(json_parse(response_elements)) AS q
  FROM (SELECT *, filter(ARRAY[%s], x -> x IS NOT NULL) AS rules FROM cloudtrail) c
  CROSS JOIN UNNEST(c.rules) AS t(rule)
),
named AS (
  SELECT *, coalesce(%s, substr(json_format(json_extract(p, '$.names')), 1, 200)) AS target,
         nullif(regexp_extract(user_identity.arn, ':assumed-role/.*/(i-[0-9a-zA-Z]{8,17})$', 1), '') AS machine_id
  FROM matched
)
SELECT rule, actor, source_ip_address AS ip, recipient_account_id AS account, machine_id AS machine,
       cast(date(event_time) AS varchar) AS day,
       cast(min(event_time) AS varchar) AS time, cast(max(event_time) AS varchar) AS last,
       min_by(event_id, event_time) AS event_id, count(DISTINCT event_id) AS count,
       count(DISTINCT CASE WHEN NOT ok THEN event_id END) AS failed,
       count(DISTINCT target) AS target_count, max(user_agent) AS agent,
       %s AS actions, %s AS regions, %s AS keys, %s AS targets,
       json_format(cast(slice(array_distinct(filter(flatten(array_agg(ARRAY[
         json_extract_scalar(q, '$.accessKey.accessKeyId'), json_extract_scalar(q, '$.credentials.accessKeyId'),
         json_extract_scalar(q, '$.user.arn'), json_extract_scalar(q, '$.role.arn'),
         IF(event_name IN ('CreateLoginProfile', 'UpdateLoginProfile') AND ok,
            'arn:aws:iam::' || recipient_account_id || ':user/' || json_extract_scalar(p, '$.userName'))])),
         x -> x IS NOT NULL)), 1, 20) AS json)) AS made
FROM named
GROUP BY 1, 2, 3, 4, 5, 6`, v, strings.Join(matches, ", "), strings.Join(paths, ", "),
		some("event_source || ':' || event_name"), some("aws_region"), some("user_identity.access_key_id"), some("target")), nil
}

// SeenQuery is what each identity did, and from where, with the first time of each.
func SeenQuery(table string, days []string) (string, error) {
	v, err := view("cloudtrail", table, days)
	if err != nil {
		return "", err
	}
	return "WITH " + v + `
SELECT actor, kind, value, cast(min(event_time) AS varchar) AS time
FROM cloudtrail
CROSS JOIN UNNEST(ARRAY['action', 'ip'], ARRAY[event_source || ':' || event_name, source_ip_address]) AS t(kind, value)
WHERE actor IS NOT NULL AND value IS NOT NULL
GROUP BY 1, 2, 3`, nil
}

var keyFormat = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)

// IssuedQuery finds the calls that gave out some temporary keys: who asked for them, and with which key.
func IssuedQuery(table string, days, keys []string) (string, error) {
	v, err := view("cloudtrail", table, days)
	if err != nil {
		return "", err
	}
	// The keys come from the log. Only text that is a key goes into the query.
	var quoted []string
	for _, k := range keys {
		if keyFormat.MatchString(k) {
			quoted = append(quoted, "'"+k+"'")
		}
	}
	if len(quoted) == 0 {
		return "", nil
	}
	return "WITH " + v + `
SELECT json_extract_scalar(response_elements, '$.credentials.accessKeyId') AS issued, actor,
       user_identity.access_key_id AS key, source_ip_address AS ip, event_name AS event, event_id,
       cast(event_time AS varchar) AS time
FROM cloudtrail
WHERE event_source = 'sts.amazonaws.com' AND ok
  AND event_name IN ('AssumeRole', 'AssumeRoleWithSAML', 'AssumeRoleWithWebIdentity', 'GetSessionToken', 'GetFederationToken')
  AND json_extract_scalar(response_elements, '$.credentials.accessKeyId') IN (` + strings.Join(quoted, ", ") + ")", nil
}

var ipFormat = regexp.MustCompile(`^[0-9a-fA-F.:]{3,45}$`)

// AroundQuery is everything that some keys and addresses did, with a rule or without one. What changed something
// goes before what only read.
func AroundQuery(table string, days, keys, ips []string) (string, error) {
	v, err := view("cloudtrail", table, days)
	if err != nil {
		return "", err
	}
	in := func(column string, values []string, format *regexp.Regexp) string {
		var quoted []string
		for _, value := range values {
			if format.MatchString(value) {
				quoted = append(quoted, "'"+value+"'")
			}
		}
		if len(quoted) == 0 {
			return "false"
		}
		return column + " IN (" + strings.Join(quoted, ", ") + ")"
	}
	return "WITH " + v + `
SELECT event_source || ':' || event_name AS action, count(DISTINCT event_id) AS count,
       count(DISTINCT CASE WHEN NOT ok THEN event_id END) AS failed, count(DISTINCT actor) AS actors
FROM cloudtrail
WHERE ` + in("user_identity.access_key_id", keys, keyFormat) + " OR " + in("source_ip_address", ips, ipFormat) + `
GROUP BY 1 ORDER BY bool_or(NOT coalesce(read_only, false)) DESC, 2 DESC LIMIT 60`, nil
}
