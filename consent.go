package privacy

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/web"
)

// ErrUnknownPurpose is returned for an undeclared consent purpose (once any purpose is declared).
var ErrUnknownPurpose = errors.New("privacy: unknown consent purpose")

// Purpose is a consent purpose: its current terms version and how long a grant lasts.
type Purpose struct {
	// Version: grants for another version don't count for Has.
	Version string
	// ExpiresAfter: a grant expires this long after it was given; zero = never.
	ExpiresAfter Period
}

// ConsentRecord is one entry of the append-only consent ledger.
type ConsentRecord struct {
	ID          int64
	SubjectType *string
	SubjectID   *string
	AnonymousID *string
	Purpose     string
	Version     *string
	// Action is granted or revoked.
	Action    string
	Source    *string
	IPAddress *string `db:"ip_address"`
	UserAgent *string
	Metadata  *db.JSON[map[string]any]
	ExpiresAt *time.Time
	CreatedAt time.Time
}

func (ConsentRecord) TableName() string { return "privacy_consent_records" }

// Updating only lets the request details change: record a new grant or revoke instead.
func (*ConsentRecord) Updating(_ context.Context, values db.Values) error {
	return requestDetailsOnly(values)
}

// Deleting always fails: anonymize the record instead.
func (*ConsentRecord) Deleting(context.Context) error { return ErrAppendOnly }

// IsActive reports a grant that hasn't expired.
func (r ConsentRecord) IsActive() bool {
	return r.Action == "granted" && (r.ExpiresAt == nil || r.ExpiresAt.After(time.Now()))
}

// ConsentSubject is whose decision it is: a user, or a visitor's anonymous id.
type ConsentSubject struct {
	User        Subject
	AnonymousID string
}

// ForUser is a user's decision.
func ForUser(user Subject) ConsentSubject { return ConsentSubject{User: user} }

// ForVisitor is a visitor's decision, such as a random id kept in a cookie.
func ForVisitor(anonymousID string) ConsentSubject { return ConsentSubject{AnonymousID: anonymousID} }

// Details are the optional details of a decision.
type Details struct {
	// Version defaults to the purpose's current version.
	Version string
	// Source is where the decision was made: banner, settings...
	Source    string
	Metadata  map[string]any
	IPAddress string
	UserAgent string
}

// DetailsFrom returns the IP address and user agent of the request.
func DetailsFrom(r *web.Request) Details { return Details{IPAddress: r.IP(), UserAgent: r.UserAgent()} }

func (p *Privacy) purpose(name string) (Purpose, error) {
	if len(p.config.Purposes) == 0 {
		return Purpose{}, nil
	}
	purpose, ok := p.config.Purposes[name]
	if !ok {
		return Purpose{}, fmt.Errorf("%w %q: declare it in privacy.Config.Purposes", ErrUnknownPurpose, name)
	}
	return purpose, nil
}

// CurrentVersion is the purpose's current terms version.
func (p *Privacy) CurrentVersion(name string) (string, error) {
	purpose, err := p.purpose(name)
	return purpose.Version, err
}

// Grant records a grant.
func (p *Privacy) Grant(ctx context.Context, subject ConsentSubject, purpose string, details Details) (ConsentRecord, error) {
	declared, err := p.purpose(purpose)
	if err != nil {
		return ConsentRecord{}, err
	}
	var expires *time.Time
	if !declared.ExpiresAfter.IsZero() {
		at := declared.ExpiresAfter.from(time.Now().UTC(), 1)
		expires = &at
	}
	if details.Version == "" {
		details.Version = declared.Version
	}
	return write(ctx, subject, purpose, "granted", details, expires)
}

// Revoke records a revocation.
func (p *Privacy) Revoke(ctx context.Context, subject ConsentSubject, purpose string, details Details) (ConsentRecord, error) {
	version, err := p.CurrentVersion(purpose)
	if err != nil {
		return ConsentRecord{}, err
	}
	details.Version = version
	return write(ctx, subject, purpose, "revoked", details, nil)
}

func write(ctx context.Context, subject ConsentSubject, purpose, action string, details Details, expires *time.Time) (ConsentRecord, error) {
	record := ConsentRecord{Purpose: purpose, Version: opt(details.Version), Action: action, Source: opt(details.Source),
		IPAddress: opt(details.IPAddress), UserAgent: opt(details.UserAgent), ExpiresAt: expires, CreatedAt: time.Now()}
	if subject.AnonymousID != "" {
		record.AnonymousID = &subject.AnonymousID
	} else {
		record.SubjectType, record.SubjectID = split(&subject.User)
	}
	if details.Metadata != nil {
		metadata := db.NewJSON(details.Metadata)
		record.Metadata = &metadata
	}
	err := model.Create(ctx, &record)
	return record, err
}

func ledger(subject ConsentSubject) *model.Builder[ConsentRecord] {
	if subject.AnonymousID != "" {
		return model.Query[ConsentRecord]().WhereEq("anonymous_id", subject.AnonymousID)
	}
	return model.Query[ConsentRecord]().WhereEq("subject_type", subject.User.Kind).WhereEq("subject_id", subject.User.ID)
}

// Latest is the subject's latest decision for a purpose, or nil.
func (p *Privacy) Latest(ctx context.Context, subject ConsentSubject, purpose string) (*ConsentRecord, error) {
	record, err := ledger(subject).WhereEq("purpose", purpose).OrderByDesc("id").First(ctx)
	if db.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &record, nil
}

// History is every decision, oldest first, for one purpose ("" = all).
func (p *Privacy) History(ctx context.Context, subject ConsentSubject, purpose string) ([]ConsentRecord, error) {
	records := ledger(subject)
	if purpose != "" {
		records = records.WhereEq("purpose", purpose)
	}
	return records.OrderBy("id").Get(ctx)
}

// Has reports whether the latest decision is an unexpired grant for the required version (the
// purpose's current version when version is "").
func (p *Privacy) Has(ctx context.Context, subject ConsentSubject, purpose, version string) (bool, error) {
	if version == "" {
		current, err := p.CurrentVersion(purpose)
		if err != nil {
			return false, err
		}
		version = current
	}
	record, err := p.Latest(ctx, subject, purpose)
	if err != nil || record == nil {
		return false, err
	}
	return record.IsActive() && (version == "" || deref(record.Version) == version), nil
}

// Claim carries a visitor's decisions over to the account they log into. For each purpose the
// visitor's latest decision is copied (source "claimed", original record id in the metadata)
// unless the user already decided after it. Returns the records created.
func (p *Privacy) Claim(ctx context.Context, anonymousID string, user Subject) ([]ConsentRecord, error) {
	visitor, err := ledger(ForVisitor(anonymousID)).OrderByDesc("id").Get(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var claimed []ConsentRecord
	for _, record := range visitor {
		if seen[record.Purpose] {
			continue
		}
		seen[record.Purpose] = true
		own, err := p.Latest(ctx, ForUser(user), record.Purpose)
		if err != nil {
			return claimed, err
		}
		// A claimed record counts as of the decision it copied.
		if own != nil && decidedAt(own) >= record.ID {
			continue
		}
		copied := ConsentRecord{Purpose: record.Purpose, Version: record.Version, Action: record.Action,
			Source: opt("claimed"), IPAddress: record.IPAddress, UserAgent: record.UserAgent, ExpiresAt: record.ExpiresAt,
			CreatedAt: time.Now()}
		copied.SubjectType, copied.SubjectID = split(&user)
		metadata := db.NewJSON(map[string]any{"anonymous_id": anonymousID, "claimed_record_id": record.ID})
		copied.Metadata = &metadata
		if err := model.Create(ctx, &copied); err != nil {
			return claimed, err
		}
		claimed = append(claimed, copied)
	}
	return claimed, nil
}

func decidedAt(r *ConsentRecord) int64 {
	if deref(r.Source) == "claimed" && r.Metadata != nil {
		switch id := r.Metadata.V["claimed_record_id"].(type) {
		case float64:
			return int64(id)
		case int64:
			return id
		}
	}
	return r.ID
}
