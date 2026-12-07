package privacy_test

import (
	"context"
	"errors"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/schema"

	"github.com/jeffersongoncalves/laravel-go-privacy"
)

const phone = "+55 11 99999-0000"

func newApp(t *testing.T) context.Context {
	t.Helper()
	client := laraveltest.New(t, laravel.Options{
		Drivers: []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{privacy.New(func(cfg *privacy.Config) {
			cfg.Models = []privacy.Model{{Name: "Customer", Table: "customers", Fields: []privacy.Field{
				{Column: "name", Anonymize: privacy.Mask, Details: map[string]string{"category": "identity"}},
				{Column: "email", Anonymize: privacy.Hash, Retention: privacy.Years(2), Details: map[string]string{"category": "contact"}},
				{Column: "phone", Retention: privacy.Years(2)},
				{Column: "tax_id", Anonymize: privacy.Keep},
			}}}
			cfg.Purposes = map[string]privacy.Purpose{"marketing": {Version: "v2"}, "analytics": {}}
		})},
	}, laraveltest.Env(map[string]string{
		"APP_KEY":      "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"DATABASE_URL": "sqlite::memory:",
	}), laraveltest.RefreshDatabase)
	ctx := client.Context()
	err := schema.Create(ctx, "customers", func(t *schema.Blueprint) {
		t.ID()
		for _, column := range []string{"name", "email", "phone", "tax_id", "zip", "diagnosis"} {
			t.String(column).Nullable()
		}
		t.Integer("age").Nullable()
		t.Timestamp("created_at").Nullable()
	})
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func customer(t *testing.T, ctx context.Context, name, email string, createdAt time.Time) int64 {
	t.Helper()
	id, err := db.Table("customers").InsertGetID(ctx, db.Values{"name": name, "email": email, "phone": phone,
		"tax_id": "123.456.789-00", "created_at": createdAt})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func TestStrategiesApply(t *testing.T) {
	if got := privacy.Mask.Apply("Taylor", "secret"); got != "T*****" {
		t.Errorf("Mask = %v", got)
	}
	if privacy.Nullify.Apply("x", "secret") != nil || privacy.Keep.Apply("x", "secret") != "x" || privacy.Hash.Apply(nil, "secret") != nil {
		t.Error("nullify/keep/nil")
	}
	hashed, _ := privacy.Hash.Apply("x", "secret").(string)
	if len(hashed) != 64 || hashed != privacy.Hash.Apply("x", "secret") {
		t.Errorf("Hash = %q, want 64 deterministic hex chars", hashed)
	}
	if got := (privacy.Period{Years: 1, Months: 6}).String(); got != "1y 6mo" {
		t.Errorf("Period = %q", got)
	}
}

func TestInventoryExportAndErasure(t *testing.T) {
	ctx := newApp(t)
	p := privacy.From(ctx)
	id := customer(t, ctx, "Taylor", "taylor@example.com", time.Now())

	rows := p.Inventory()
	if len(rows) != 4 || rows[0]["model"] != "Customer" || rows[0]["column"] != "name" || rows[0]["anonymize"] != "mask" ||
		rows[0]["category"] != "identity" || rows[1]["retention"] != "2y" || rows[2]["anonymize"] != "nullify" {
		t.Errorf("Inventory = %v", rows)
	}

	data := must[map[string]any](t)(p.Export(ctx, "Customer", id))
	if data["email"] != "taylor@example.com" {
		t.Errorf("Export = %v", data)
	}
	if _, ok := data["zip"]; ok {
		t.Error("only declared columns")
	}

	columns := must[[]string](t)(p.Anonymize(ctx, "Customer", id))
	if len(columns) != 3 || columns[0] != "name" || columns[1] != "email" || columns[2] != "phone" {
		t.Errorf("Anonymize = %v", columns)
	}
	data = must[map[string]any](t)(p.Export(ctx, "Customer", id))
	if email, _ := data["email"].(string); data["name"] != "T*****" || len(email) != 64 || data["phone"] != nil || data["tax_id"] != "123.456.789-00" {
		t.Errorf("after erasure = %v", data)
	}

	logs := must[[]privacy.AuditLog](t)(model.Query[privacy.AuditLog]().Get(ctx))
	if len(logs) != 1 || logs[0].Action != "anonymized" || *logs[0].SubjectID != "1" {
		t.Errorf("audit = %+v", logs)
	}
	if n := must[int](t)(model.Query[privacy.Tombstone]().Count(ctx)); n != 3 {
		t.Errorf("tombstones = %d", n)
	}
	if _, err := p.Anonymize(ctx, "Nope", 1); !errors.Is(err, privacy.ErrUnknownModel) {
		t.Errorf("unknown model = %v", err)
	}
	if _, err := p.Export(ctx, "Customer", 99); !db.IsNotFound(err) {
		t.Errorf("missing record = %v", err)
	}
}

func TestTheAuditLogIsAppendOnlyAndChained(t *testing.T) {
	ctx := newApp(t)
	p := privacy.From(ctx)
	taylor, customer := privacy.NewSubject("User", 1), privacy.NewSubject("Customer", 7)
	first := must[privacy.AuditLog](t)(p.Record(ctx, privacy.Entry{Action: "viewed", Actor: &taylor, Subject: &customer,
		Columns: []string{"email"}, Purpose: "support", Metadata: map[string]any{"ticket": 42}}))
	second := must[privacy.AuditLog](t)(p.Record(ctx, privacy.Entry{Action: "exported"}))
	third := must[privacy.AuditLog](t)(p.Record(ctx, privacy.Entry{Action: "viewed"}))
	if second.PreviousHash == nil || *second.PreviousHash != first.Hash {
		t.Error("second should chain to first")
	}
	if broken := must[int64](t)(p.VerifyAudit(ctx)); broken != 0 {
		t.Errorf("VerifyAudit = %d", broken)
	}

	if err := model.Update(ctx, &second, db.Values{"action": "deleted"}); !errors.Is(err, privacy.ErrAppendOnly) {
		t.Errorf("update = %v", err)
	}
	if err := model.Delete(ctx, &third); !errors.Is(err, privacy.ErrAppendOnly) {
		t.Errorf("delete = %v", err)
	}
	if err := model.Update(ctx, &second, db.Values{"ip_address": "0.0.0.0"}); err != nil {
		t.Fatal(err)
	}
	if broken := must[int64](t)(p.VerifyAudit(ctx)); broken != 0 {
		t.Errorf("request details may be anonymized, VerifyAudit = %d", broken)
	}

	if _, err := db.Table("privacy_audit_logs").WhereEq("id", second.ID).Update(ctx, db.Values{"action": "tampered"}); err != nil {
		t.Fatal(err)
	}
	if broken := must[int64](t)(p.VerifyAudit(ctx)); broken != second.ID {
		t.Errorf("VerifyAudit = %d, want %d", broken, second.ID)
	}
}

func TestConsentLedger(t *testing.T) {
	ctx := newApp(t)
	p := privacy.From(ctx)
	user := privacy.ForUser(privacy.NewSubject("User", 1))
	has := func(purpose, version string) bool { return must[bool](t)(p.Has(ctx, user, purpose, version)) }
	if has("marketing", "") {
		t.Error("no decision yet")
	}

	record := must[privacy.ConsentRecord](t)(p.Grant(ctx, user, "marketing", privacy.Details{Source: "banner"}))
	if *record.Version != "v2" {
		t.Errorf("version = %v, want the current one", *record.Version)
	}
	if !has("marketing", "") || has("marketing", "v3") {
		t.Error("granted v2")
	}
	must[privacy.ConsentRecord](t)(p.Revoke(ctx, user, "marketing", privacy.Details{}))
	if has("marketing", "") {
		t.Error("revoked")
	}
	if n := len(must[[]privacy.ConsentRecord](t)(p.History(ctx, user, "marketing"))); n != 2 {
		t.Errorf("history = %d", n)
	}
	if _, err := p.Grant(ctx, user, "unknown", privacy.Details{}); !errors.Is(err, privacy.ErrUnknownPurpose) {
		t.Errorf("unknown purpose = %v", err)
	}
	if err := model.Delete(ctx, &record); !errors.Is(err, privacy.ErrAppendOnly) {
		t.Errorf("delete = %v", err)
	}

	// A visitor decides, then logs in.
	visitor := privacy.ForVisitor("visitor-1")
	must[privacy.ConsentRecord](t)(p.Grant(ctx, visitor, "analytics", privacy.Details{}))
	must[privacy.ConsentRecord](t)(p.Grant(ctx, visitor, "marketing", privacy.Details{}))
	if n := len(must[[]privacy.ConsentRecord](t)(p.Claim(ctx, "visitor-1", privacy.NewSubject("User", 1)))); n != 2 {
		t.Errorf("claimed = %d, the visitor decided after the user's revoke", n)
	}
	if !has("analytics", "") || !has("marketing", "") {
		t.Error("claimed grants count")
	}
	if n := len(must[[]privacy.ConsentRecord](t)(p.Claim(ctx, "visitor-1", privacy.NewSubject("User", 1)))); n != 0 {
		t.Errorf("claiming twice = %d", n)
	}
}

func TestRetentionAnonymizesExpiredColumnsAndReappliesAfterARestore(t *testing.T) {
	ctx := newApp(t)
	p := privacy.From(ctx)
	old := customer(t, ctx, "Old", "old@example.com", time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
	fresh := customer(t, ctx, "Fresh", "fresh@example.com", time.Now())
	export := func(id int64) map[string]any { return must[map[string]any](t)(p.Export(ctx, "Customer", id)) }

	report := must[[]privacy.RetentionRow](t)(p.ApplyRetention(ctx, true))
	if len(report) != 2 || report[0].Records != 1 || report[1].Records != 1 || report[0].Retention != "2y" {
		t.Errorf("dry run = %+v, email and phone share the 2-year group", report)
	}
	if export(old)["phone"] != phone {
		t.Error("dry run changed data")
	}

	must[[]privacy.RetentionRow](t)(p.ApplyRetention(ctx, false))
	data := export(old)
	if email, _ := data["email"].(string); data["phone"] != nil || len(email) != 64 || data["name"] != "Old" {
		t.Errorf("after retention = %v", data)
	}
	if export(fresh)["phone"] != phone {
		t.Error("fresh record anonymized")
	}
	for _, row := range must[[]privacy.RetentionRow](t)(p.ApplyRetention(ctx, false)) {
		if row.Records != 0 {
			t.Errorf("tombstoned rows counted again: %+v", row)
		}
	}

	// A backup restore brings the phone back.
	if _, err := db.Table("customers").WhereEq("id", old).Update(ctx, db.Values{"phone": phone}); err != nil {
		t.Fatal(err)
	}
	if n := must[int](t)(p.Reapply(ctx)); n != 1 {
		t.Errorf("Reapply = %d", n)
	}
	if export(old)["phone"] != nil {
		t.Error("phone should be nullified again")
	}
	if n := must[int](t)(p.Reapply(ctx)); n != 0 {
		t.Errorf("second Reapply = %d", n)
	}
}

func TestKAnonymityAndLDiversity(t *testing.T) {
	ctx := newApp(t)
	for _, row := range []db.Values{
		{"zip": "01310-100", "age": 31, "diagnosis": "flu"},
		{"zip": "01311-200", "age": 35, "diagnosis": "cold"},
		{"zip": "01312-300", "age": 38, "diagnosis": "flu"},
		{"zip": "22041-000", "age": 52, "diagnosis": "flu"},
		{"zip": "22042-000", "age": 57, "diagnosis": "flu"},
	} {
		if err := db.Table("customers").Insert(ctx, row); err != nil {
			t.Fatal(err)
		}
	}

	raw := must[privacy.KAnonymity](t)(privacy.MeasureKAnonymity(ctx, "customers",
		[]privacy.Quasi{privacy.Column("zip"), privacy.Column("age")}, 2, ""))
	if raw.Groups != 5 || raw.K != 1 || raw.RowsBelowK != 5 || raw.L != nil {
		t.Errorf("raw = %+v", raw)
	}

	generalized := []privacy.Quasi{privacy.Column("zip").Prefix(3), privacy.Column("age").Range(10)}
	result := must[privacy.KAnonymity](t)(privacy.MeasureKAnonymity(ctx, "customers", generalized, 2, "diagnosis"))
	if result.Rows != 5 || result.Groups != 2 || result.K != 2 || result.RowsBelowK != 0 || result.L == nil || *result.L != 1 {
		t.Errorf("generalized = %+v, the 220/50-59 group only has flu", result)
	}
	if _, err := privacy.MeasureKAnonymity(ctx, "customers", generalized, 0, ""); !errors.Is(err, privacy.ErrInvalidK) {
		t.Errorf("k = 0: %v", err)
	}
}
