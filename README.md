![Laravel Go Privacy](banners/laravel-go-privacy.png)

# Laravel Go Privacy

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-privacy?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-privacy/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-privacy/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-privacy/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-privacy?style=flat-square)](LICENSE.md)

Privacy engine (LGPD / GDPR) for [Laravel for Go](https://go.laravel.com). Declare which columns of your tables hold personal data, then get:

- an inventory of the personal data;
- data export (access / portability requests);
- anonymization (erasure) per column: nullify, HMAC hash, mask or keep;
- retention periods, with tombstones so a restored backup can be re-anonymized;
- a hash-chained, append-only audit log;
- a consent ledger with versioned purposes, expiry and visitor → user claiming;
- k-anonymity and l-diversity measurement.

Go port of [jeffersongoncalves/laravel-privacy](https://github.com/jeffersongoncalves/laravel-privacy). The engine works on tables by name (no model traits), and failures are returned as errors (`ErrUnknownModel`, `ErrUnknownPurpose`, `ErrAppendOnly`, `ErrNoHashKey`, `*db.NotFoundError`).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-privacy
```

```go
import "github.com/jeffersongoncalves/laravel-go-privacy"

laravel.Options{
	Packages: []laravel.Package{privacy.New(func(cfg *privacy.Config) {
		cfg.Models = []privacy.Model{{Name: "Customer", Table: "customers", Fields: []privacy.Field{
			{Column: "name", Anonymize: privacy.Mask, Details: map[string]string{"category": "identity"}},
			{Column: "email", Anonymize: privacy.Hash, Retention: privacy.Years(2)},
			{Column: "phone", Retention: privacy.Years(2)}, // nullified
			{Column: "tax_id", Anonymize: privacy.Keep},     // legal duty: survives erasure
		}}}
		cfg.Purposes = map[string]privacy.Purpose{
			"marketing": {Version: "v2", ExpiresAfter: privacy.Years(1)},
			"analytics": {},
		}
	})},
}
```

`Register` adds the `privacy_audit_logs`, `privacy_consent_records` and `privacy_tombstones` migrations and the commands below. `Model.Key` defaults to `id` and `Model.RetentionStart` to `created_at`.

| Env | Default | Meaning |
|---|---|---|
| `PRIVACY_HASH_KEY` | `APP_KEY` | HMAC key for hashed columns, tombstones and the audit chain |

## Usage

```go
p := privacy.From(r)

p.Inventory()                              // []map[string]string: model, table, column, retention, anonymize, details
data, err := p.Export(r, "Customer", 7)    // declared columns only
columns, err := p.Anonymize(r, "Customer", 7) // + tombstones + "anonymized" audit entry

// Audit log (column names only, never values)
actor, subject := privacy.NewSubject("User", 1), privacy.NewSubject("Customer", 7)
p.Record(r, privacy.Entry{Action: "viewed", Actor: &actor, Subject: &subject, Columns: []string{"email"}}.Request(r))
broken, err := p.VerifyAudit(r) // 0 = intact, else the first broken entry id

// Consent
user := privacy.ForUser(privacy.NewSubject("User", 1))
p.Grant(r, user, "marketing", privacy.DetailsFrom(r))
ok, err := p.Has(r, user, "marketing", "") // latest decision is an unexpired grant for the current version
p.Revoke(r, user, "marketing", privacy.Details{Source: "settings"})
p.Claim(r, visitorID, privacy.NewSubject("User", 1)) // copy a visitor's decisions on login

// Retention
report, err := p.ApplyRetention(ctx, false)
count, err := p.Reapply(ctx) // after a backup restore

// k-anonymity
result, err := privacy.MeasureKAnonymity(ctx, "customers",
	[]privacy.Quasi{privacy.Column("zip").Prefix(3), privacy.Column("age").Range(10)}, 5, "diagnosis")
result.K // smallest group; result.L = l-diversity
```

Audit logs and consent records are append-only: model hooks reject updates (except `ip_address` / `user_agent`, so request details can be anonymized) and deletes.

## Commands

```bash
privacy:inventory [--json]
privacy:retention [--dry-run]
privacy:reapply
privacy:audit-verify
```

Schedule retention daily:

```go
app.Schedule(func(ctx context.Context, s *schedule.Schedule) {
	s.Call("privacy-retention", func(ctx context.Context) error {
		_, err := privacy.From(ctx).ApplyRetention(ctx, false)
		return err
	}).DailyAt("03:00")
})
```

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
