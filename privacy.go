// Package privacy is a privacy engine for Laravel for Go: declare which columns of your tables
// hold personal data, then get an inventory, data export, anonymization (erasure), retention with
// tombstones, a hash-chained append-only audit log, a consent ledger and k-anonymity measurement.
//
// The engine reads and writes your tables by name through the query builder, so it works with any
// model: declare each table as a [Model] in [Config].
package privacy

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/model"
)

// ErrNoHashKey is returned when neither PRIVACY_HASH_KEY nor APP_KEY is set.
var ErrNoHashKey = errors.New("privacy: set PRIVACY_HASH_KEY or APP_KEY to hash personal data")

// ErrUnknownModel is returned for a model name that isn't declared.
var ErrUnknownModel = errors.New("privacy: unknown model")

// Strategy is what happens to a column's value on erasure or when its retention ends.
type Strategy string

const (
	// Nullify sets the column to NULL (the default).
	Nullify Strategy = "nullify"
	// Hash stores the HMAC-SHA256 of the value (keyed with the hash key): still joinable, no longer readable.
	Hash Strategy = "hash"
	// Mask keeps the first character and masks the rest with *.
	Mask Strategy = "mask"
	// Keep survives erasure (legal duty). Retention still nullifies it when its period ends.
	Keep Strategy = "keep"
)

// Apply anonymizes value. nil stays nil.
func (s Strategy) Apply(value any, key string) any {
	if value == nil || s == Keep {
		return value
	}
	switch s {
	case Hash:
		return hmacHex(key, plain(value))
	case Mask:
		runes := []rune(plain(value))
		if len(runes) == 0 {
			return ""
		}
		return string(runes[0]) + strings.Repeat("*", len(runes)-1)
	default:
		return nil
	}
}

// Period is a calendar period such as Years(5).
type Period struct{ Years, Months, Days int }

// Years is a period of n years.
func Years(n int) Period { return Period{Years: n} }

// Months is a period of n months.
func Months(n int) Period { return Period{Months: n} }

// Days is a period of n days.
func Days(n int) Period { return Period{Days: n} }

// IsZero reports whether the period is empty (no retention / no expiry).
func (p Period) IsZero() bool { return p == Period{} }

// String is the compact form: 2y, 6mo, 1y 6mo 15d.
func (p Period) String() string {
	var parts []string
	for _, part := range []struct {
		n    int
		unit string
	}{{p.Years, "y"}, {p.Months, "mo"}, {p.Days, "d"}} {
		if part.n != 0 {
			parts = append(parts, strconv.Itoa(part.n)+part.unit)
		}
	}
	return strings.Join(parts, " ")
}

func (p Period) from(t time.Time, sign int) time.Time {
	return t.AddDate(sign*p.Years, sign*p.Months, sign*p.Days)
}

// Field is one column declared as personal data.
type Field struct {
	Column string
	// Retention is counted from the model's RetentionStart column; zero = kept until erased.
	Retention Period
	// Anonymize defaults to Nullify.
	Anonymize Strategy
	// Details are free-form inventory details: category, purpose, legal basis, sensitive...
	Details map[string]string
}

func (f Field) strategy() Strategy {
	if f.Anonymize == "" {
		return Nullify
	}
	return f.Anonymize
}

// Model is a table holding personal data.
type Model struct {
	// Name is used in tombstones, audit entries and the inventory, such as User.
	Name  string
	Table string
	// Key defaults to id.
	Key string
	// RetentionStart is the column retention is counted from, default created_at.
	RetentionStart string
	Fields         []Field
}

func (m Model) key() string {
	if m.Key == "" {
		return "id"
	}
	return m.Key
}

func (m Model) retentionStart() string {
	if m.RetentionStart == "" {
		return "created_at"
	}
	return m.RetentionStart
}

// Subject is who did something or whom it is about: a type label and an id.
type Subject struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

// NewSubject builds a subject from any id (formatted with fmt.Sprint).
func NewSubject(kind string, id any) Subject { return Subject{Kind: kind, ID: fmt.Sprint(id)} }

// Config holds the models, consent purposes and hash key.
type Config struct {
	Models []Model
	// Purposes declares the consent purposes. Once any is declared, unknown purposes are rejected.
	Purposes map[string]Purpose
	// HashKey is PRIVACY_HASH_KEY, falling back to APP_KEY.
	HashKey string
}

// Privacy is the privacy engine.
type Privacy struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the package. configure runs after the env vars.
func New(configure ...func(cfg *Config)) *Privacy {
	var cfg Config
	for _, c := range configure {
		c(&cfg)
	}
	return &Privacy{configure: configure, config: cfg}
}

// Register reads PRIVACY_HASH_KEY (falling back to APP_KEY), adds the migrations and the
// privacy:* commands.
func (p *Privacy) Register(app *laravel.Registrar) error {
	cfg := Config{HashKey: app.Env().String("PRIVACY_HASH_KEY", "")}
	if cfg.HashKey == "" {
		cfg.HashKey = app.Config().App.Key
	}
	for _, c := range p.configure {
		c(&cfg)
	}
	p.config = cfg
	app.Services(p)
	app.Migrations(Migrations...)
	app.Commands(&InventoryCommand{}, &RetentionCommand{}, &ReapplyCommand{}, &VerifyCommand{})
	return nil
}

// From resolves the registered service.
func From(ctx context.Context) *Privacy { return laravel.ServicesOf[*Privacy](ctx) }

func (p *Privacy) key() (string, error) {
	if p.config.HashKey == "" {
		return "", ErrNoHashKey
	}
	return p.config.HashKey, nil
}

func (p *Privacy) model(name string) (Model, error) {
	for _, m := range p.config.Models {
		if m.Name == name {
			return m, nil
		}
	}
	return Model{}, fmt.Errorf("%w %q: declare it in privacy.Config.Models", ErrUnknownModel, name)
}

// Inventory lists the declared personal data: one row per column, with model, table, column,
// retention, anonymize and the field's details.
func (p *Privacy) Inventory() []map[string]string {
	var rows []map[string]string
	for _, m := range p.config.Models {
		for _, f := range m.Fields {
			row := maps.Clone(f.Details)
			if row == nil {
				row = map[string]string{}
			}
			row["model"], row["table"], row["column"] = m.Name, m.Table, f.Column
			row["retention"], row["anonymize"] = f.Retention.String(), string(f.strategy())
			rows = append(rows, row)
		}
	}
	return rows
}

// Export returns the declared personal data of one record (access / portability request), or a
// *db.NotFoundError.
func (p *Privacy) Export(ctx context.Context, name string, id any) (map[string]any, error) {
	m, err := p.model(name)
	if err != nil {
		return nil, err
	}
	columns := make([]string, len(m.Fields))
	for i, f := range m.Fields {
		columns[i] = f.Column
	}
	return first(ctx, m, id, columns)
}

// Anonymize erases one record's personal data: applies each field's strategy (Keep fields stay),
// tombstones the columns and appends an "anonymized" audit entry. Returns the columns anonymized.
func (p *Privacy) Anonymize(ctx context.Context, name string, id any) ([]string, error) {
	m, err := p.model(name)
	if err != nil {
		return nil, err
	}
	var fields []Field
	for _, f := range m.Fields {
		if f.strategy() != Keep {
			fields = append(fields, f)
		}
	}
	columns, err := p.writeAnonymized(ctx, m, id, fields, Field.strategy)
	if err != nil {
		return nil, err
	}
	subject := NewSubject(m.Name, id)
	_, err = p.Record(ctx, Entry{Action: "anonymized", Subject: &subject, Columns: columns})
	return columns, err
}

// writeAnonymized reads the fields, applies strategy, writes them back and tombstones them, in
// one transaction.
func (p *Privacy) writeAnonymized(ctx context.Context, m Model, id any, fields []Field, strategy func(Field) Strategy) ([]string, error) {
	if len(fields) == 0 {
		return nil, nil
	}
	key, err := p.key()
	if err != nil {
		return nil, err
	}
	columns := make([]string, len(fields))
	for i, f := range fields {
		columns[i] = f.Column
	}
	row, err := first(ctx, m, id, columns)
	if err != nil {
		return nil, err
	}
	values := db.Values{}
	for _, f := range fields {
		values[f.Column] = strategy(f).Apply(row[f.Column], key)
	}
	err = db.Transaction(ctx, func(ctx context.Context) error {
		if _, err := db.Table(m.Table).WhereEq(m.key(), id).Update(ctx, values); err != nil {
			return err
		}
		for _, column := range columns {
			if err := tombstone(ctx, m.Name, fmt.Sprint(id), column, values[column], key); err != nil {
				return err
			}
		}
		return nil
	})
	return columns, err
}

// first reads columns of one record as a map, or a *db.NotFoundError.
func first(ctx context.Context, m Model, id any, columns []string) (map[string]any, error) {
	rows, err := records(ctx, db.Table(m.Table).Select(columns...).WhereEq(m.key(), id).Limit(1))
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, &db.NotFoundError{Table: m.Table}
	}
	return rows[0], nil
}

// records runs q and returns its rows by column name ([]byte read as string).
func records(ctx context.Context, q *db.Query) ([]map[string]any, error) {
	query, args, err := q.ToSQL(ctx)
	if err != nil {
		return nil, err
	}
	result, err := db.From(ctx).QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer result.Close()
	columns, err := result.Columns()
	if err != nil {
		return nil, err
	}
	var out []map[string]any
	for result.Next() {
		values := make([]any, len(columns))
		targets := make([]any, len(columns))
		for i := range values {
			targets[i] = &values[i]
		}
		if err := result.Scan(targets...); err != nil {
			return nil, err
		}
		row := make(map[string]any, len(columns))
		for i, column := range columns {
			row[column] = normalize(values[i])
		}
		out = append(out, row)
	}
	return out, result.Err()
}

func normalize(value any) any {
	switch v := value.(type) {
	case []byte:
		return string(v)
	case int:
		return int64(v)
	}
	return value
}

// plain is a value as text: strings as is, everything else as JSON.
func plain(value any) string {
	if s, ok := value.(string); ok {
		return s
	}
	return jsonText(value)
}

func jsonText(value any) string {
	b, _ := json.Marshal(value)
	return string(b)
}

func hmacHex(key, message string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}

func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Tombstone is one anonymized column of one record, with a fingerprint of its anonymized value.
type Tombstone struct {
	ID          int64
	ModelType   string
	ModelID     string
	Column      string
	Fingerprint string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func (Tombstone) TableName() string { return "privacy_tombstones" }

func fingerprint(value any, key string) string { return hmacHex(key, jsonText(normalize(value))) }

func tombstone(ctx context.Context, modelType, modelID, column string, value any, key string) error {
	fp := fingerprint(value, key)
	existing, err := model.Query[Tombstone]().WhereEq("model_type", modelType).WhereEq("model_id", modelID).
		WhereEq("column", column).First(ctx)
	if err == nil {
		return model.Update(ctx, &existing, db.Values{"fingerprint": fp})
	}
	if !db.IsNotFound(err) {
		return err
	}
	return model.Create(ctx, &Tombstone{ModelType: modelType, ModelID: modelID, Column: column, Fingerprint: fp})
}

// RetentionRow is one line of a retention run.
type RetentionRow struct {
	Model, Column, Retention string
	Records                  int
}

// retentionStrategy: Keep only shields a column from erasure; once retention ends it is nullified.
func retentionStrategy(f Field) Strategy {
	if s := f.strategy(); s != Keep {
		return s
	}
	return Nullify
}

// ApplyRetention anonymizes every column whose retention period ended (counted from the model's
// RetentionStart column). Already tombstoned records are skipped. With dryRun, only counts.
func (p *Privacy) ApplyRetention(ctx context.Context, dryRun bool) ([]RetentionRow, error) {
	var report []RetentionRow
	for _, m := range p.config.Models {
		groups := map[string][]Field{}
		for _, f := range m.Fields {
			if !f.Retention.IsZero() {
				groups[f.Retention.String()] = append(groups[f.Retention.String()], f)
			}
		}
		for _, label := range slices.Sorted(maps.Keys(groups)) {
			fields := groups[label]
			cutoff := fields[0].Retention.from(time.Now().UTC(), -1)
			// ponytail: reads every expired key each run and skips tombstoned ones in memory;
			// add an indexed "anonymized" marker if that ever gets slow.
			ids, err := db.Table(m.Table).WhereNotNull(m.retentionStart()).WhereLt(m.retentionStart(), cutoff).
				Pluck[any](ctx, m.key())
			if err != nil {
				return nil, err
			}
			done, err := model.Query[Tombstone]().WhereEq("model_type", m.Name).WhereEq("column", fields[0].Column).
				Pluck[string](ctx, "model_id")
			if err != nil {
				return nil, err
			}
			records := 0
			for _, id := range ids {
				id = normalize(id)
				if slices.Contains(done, fmt.Sprint(id)) {
					continue
				}
				records++
				if !dryRun {
					if _, err := p.writeAnonymized(ctx, m, id, fields, retentionStrategy); err != nil {
						return nil, err
					}
				}
			}
			for _, f := range fields {
				report = append(report, RetentionRow{Model: m.Name, Column: f.Column, Retention: label, Records: records})
			}
		}
	}
	return report, nil
}

// Reapply re-anonymizes tombstoned columns whose value changed since (such as after restoring a
// backup). Returns how many columns were re-anonymized.
func (p *Privacy) Reapply(ctx context.Context) (int, error) {
	key, err := p.key()
	if err != nil {
		return 0, err
	}
	// ponytail: one query per tombstone; batch by model if tombstones reach the millions.
	tombstones, err := model.Query[Tombstone]().OrderBy("id").Get(ctx)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, t := range tombstones {
		m, err := p.model(t.ModelType)
		if err != nil {
			continue
		}
		i := slices.IndexFunc(m.Fields, func(f Field) bool { return f.Column == t.Column })
		if i < 0 {
			continue
		}
		var id any = t.ModelID
		if n, err := strconv.ParseInt(t.ModelID, 10, 64); err == nil {
			id = n
		}
		row, err := first(ctx, m, id, []string{t.Column})
		if db.IsNotFound(err) {
			continue
		}
		if err != nil {
			return count, err
		}
		if fingerprint(row[t.Column], key) == t.Fingerprint {
			continue
		}
		if _, err := p.writeAnonymized(ctx, m, id, m.Fields[i:i+1], retentionStrategy); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}
