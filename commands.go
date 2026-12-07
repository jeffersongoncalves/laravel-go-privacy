package privacy

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.laravel.com/console"
	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// InventoryCommand is privacy:inventory [--json].
type InventoryCommand struct{ json bool }

func (*InventoryCommand) Name() string        { return "privacy:inventory" }
func (*InventoryCommand) Description() string { return "List the declared personal data columns" }
func (c *InventoryCommand) Flags(flags *flag.FlagSet) {
	flags.BoolVar(&c.json, "json", false, "Print JSON")
}
func (c *InventoryCommand) Run(ctx context.Context, out *console.Console) error {
	rows := From(ctx).Inventory()
	switch {
	case c.json:
		b, err := json.MarshalIndent(rows, "", "  ")
		if err != nil {
			return err
		}
		out.Line(string(b))
	case len(rows) == 0:
		out.Info("No personal data declared. Add models to privacy.Config.Models.")
	default:
		for _, row := range rows {
			var line []string
			for _, k := range slices.Sorted(maps.Keys(row)) {
				line = append(line, k+"="+row[k])
			}
			out.Line(strings.Join(line, "  "))
		}
	}
	return nil
}

// RetentionCommand is privacy:retention [--dry-run].
type RetentionCommand struct{ dryRun bool }

func (*RetentionCommand) Name() string { return "privacy:retention" }
func (*RetentionCommand) Description() string {
	return "Anonymize personal data whose retention period ended"
}
func (c *RetentionCommand) Flags(flags *flag.FlagSet) {
	flags.BoolVar(&c.dryRun, "dry-run", false, "Only count the records")
}
func (c *RetentionCommand) Run(ctx context.Context, out *console.Console) error {
	report, err := From(ctx).ApplyRetention(ctx, c.dryRun)
	if err != nil {
		return err
	}
	if len(report) == 0 {
		out.Info("No personal data with a retention period declared.")
	}
	verb := "anonymized"
	if c.dryRun {
		verb = "would anonymize"
	}
	for _, row := range report {
		out.Linef("%s.%s (%s): %s %d", row.Model, row.Column, row.Retention, verb, row.Records)
	}
	return nil
}

// ReapplyCommand is privacy:reapply.
type ReapplyCommand struct{}

func (*ReapplyCommand) Name() string { return "privacy:reapply" }
func (*ReapplyCommand) Description() string {
	return "Re-anonymize tombstoned columns that came back (backup restore)"
}
func (*ReapplyCommand) Flags(*flag.FlagSet) {}
func (*ReapplyCommand) Run(ctx context.Context, out *console.Console) error {
	count, err := From(ctx).Reapply(ctx)
	if err != nil {
		return err
	}
	out.Successf("%d column(s) re-anonymized.", count)
	return nil
}

// VerifyCommand is privacy:audit-verify.
type VerifyCommand struct{}

func (*VerifyCommand) Name() string        { return "privacy:audit-verify" }
func (*VerifyCommand) Description() string { return "Check that the audit log hash chain is intact" }
func (*VerifyCommand) Flags(*flag.FlagSet) {}
func (*VerifyCommand) Run(ctx context.Context, out *console.Console) error {
	broken, err := From(ctx).VerifyAudit(ctx)
	if err != nil {
		return err
	}
	if broken != 0 {
		return fmt.Errorf("the audit log chain breaks at entry #%d: it or the entry before it was altered, removed or inserted", broken)
	}
	out.Success("The audit log is intact.")
	return nil
}

// Migrations creates privacy_audit_logs, privacy_consent_records and privacy_tombstones;
// Register adds them.
var Migrations = []db.Migration{
	{Name: "2026_12_06_100000_create_privacy_tables", Run: func(ctx context.Context) error {
		err := schema.Create(ctx, "privacy_audit_logs", func(t *schema.Blueprint) {
			t.ID()
			t.String("actor_type").Nullable()
			t.String("actor_id").Nullable()
			t.String("action").Index()
			t.String("subject_type").Nullable()
			t.String("subject_id").Nullable()
			t.JSON("columns").Nullable()
			t.String("purpose").Nullable()
			t.JSON("metadata").Nullable()
			t.String("ip_address").Length(45).Nullable()
			t.Text("user_agent").Nullable()
			t.String("previous_hash").Length(64).Nullable()
			t.String("hash").Length(64)
			t.Timestamp("created_at")
			t.Index("subject_type", "subject_id")
		})
		if err != nil {
			return err
		}
		err = schema.Create(ctx, "privacy_consent_records", func(t *schema.Blueprint) {
			t.ID()
			t.String("subject_type").Nullable()
			t.String("subject_id").Nullable()
			t.String("anonymous_id").Nullable().Index()
			t.String("purpose")
			t.String("version").Nullable()
			t.String("action")
			t.String("source").Nullable()
			t.String("ip_address").Length(45).Nullable()
			t.Text("user_agent").Nullable()
			t.JSON("metadata").Nullable()
			t.Timestamp("expires_at").Nullable()
			t.Timestamp("created_at")
			t.Index("subject_type", "subject_id", "purpose")
		})
		if err != nil {
			return err
		}
		return schema.Create(ctx, "privacy_tombstones", func(t *schema.Blueprint) {
			t.ID()
			t.String("model_type")
			t.String("model_id")
			t.String("column")
			t.String("fingerprint").Length(64)
			t.Timestamps()
			t.Unique("model_type", "model_id", "column")
		})
	}},
}
