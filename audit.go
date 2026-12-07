package privacy

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/web"
)

// ErrAppendOnly is returned when an audit log or consent record would be changed or deleted.
// Only the request details (ip_address, user_agent) may be updated, to anonymize them.
var ErrAppendOnly = errors.New("privacy: append-only record")

// AuditLog is one entry of the append-only, hash-chained log of who did what to whose personal
// data. Each entry stores the HMAC-SHA256 of its content and the previous entry's hash, so
// VerifyAudit finds an entry that was altered, removed from the middle or inserted out of order.
type AuditLog struct {
	ID           int64
	ActorType    *string
	ActorID      *string
	Action       string
	SubjectType  *string
	SubjectID    *string
	Columns      *db.JSON[[]string]
	Purpose      *string
	Metadata     *db.JSON[map[string]any]
	IPAddress    *string `db:"ip_address"`
	UserAgent    *string
	PreviousHash *string
	Hash         string
	CreatedAt    time.Time
}

func (AuditLog) TableName() string { return "privacy_audit_logs" }

// Updating only lets the request details change.
func (*AuditLog) Updating(_ context.Context, values db.Values) error {
	return requestDetailsOnly(values)
}

// Deleting always fails.
func (*AuditLog) Deleting(context.Context) error { return ErrAppendOnly }

func requestDetailsOnly(values db.Values) error {
	for column := range values {
		if column != "ip_address" && column != "user_agent" {
			return ErrAppendOnly
		}
	}
	return nil
}

// ChainPayload is the JSON array the hash covers (request details excluded, so they can be
// anonymized).
func (l *AuditLog) ChainPayload() string {
	var columns []string
	if l.Columns != nil {
		columns = l.Columns.V
	}
	var metadata map[string]any
	if l.Metadata != nil {
		metadata = l.Metadata.V
	}
	b, _ := json.Marshal([]any{l.PreviousHash, l.ActorType, l.ActorID, l.Action, l.SubjectType, l.SubjectID,
		columns, l.Purpose, metadata, l.CreatedAt.UTC().Format(time.DateTime)})
	return string(b)
}

// Entry is an audit entry to append. Column names only, never values.
type Entry struct {
	Action    string
	Subject   *Subject
	Actor     *Subject
	Columns   []string
	Purpose   string
	Metadata  map[string]any
	IPAddress string
	UserAgent string
}

// Request fills the IP address and user agent from the request.
func (e Entry) Request(r *web.Request) Entry {
	e.IPAddress, e.UserAgent = r.IP(), r.UserAgent()
	return e
}

func split(s *Subject) (*string, *string) {
	if s == nil {
		return nil, nil
	}
	return &s.Kind, &s.ID
}

// Record appends an entry, chained to the latest one.
func (p *Privacy) Record(ctx context.Context, e Entry) (AuditLog, error) {
	key, err := p.key()
	if err != nil {
		return AuditLog{}, err
	}
	var log AuditLog
	err = db.Transaction(ctx, func(ctx context.Context) error {
		// ponytail: no row lock, so two concurrent writers can fork the chain; VerifyAudit reports it.
		log = AuditLog{Action: e.Action, Purpose: opt(e.Purpose), IPAddress: opt(e.IPAddress), UserAgent: opt(e.UserAgent),
			CreatedAt: time.Now().UTC().Truncate(time.Second)}
		previous, err := model.Query[AuditLog]().OrderByDesc("id").First(ctx)
		if err == nil {
			log.PreviousHash = &previous.Hash
		} else if !db.IsNotFound(err) {
			return err
		}
		log.ActorType, log.ActorID = split(e.Actor)
		log.SubjectType, log.SubjectID = split(e.Subject)
		if len(e.Columns) > 0 {
			columns := db.NewJSON(e.Columns)
			log.Columns = &columns
		}
		if e.Metadata != nil {
			metadata := db.NewJSON(e.Metadata)
			log.Metadata = &metadata
		}
		log.Hash = hmacHex(key, log.ChainPayload())
		return model.Create(ctx, &log)
	})
	return log, err
}

// VerifyAudit walks the chain and returns the id of the first broken entry; 0 when intact. The
// oldest kept entry is the anchor, so pruning old entries keeps the rest verifiable.
func (p *Privacy) VerifyAudit(ctx context.Context) (int64, error) {
	key, err := p.key()
	if err != nil {
		return 0, err
	}
	// ponytail: loads the whole log; switch to LazyByID when it grows past memory.
	logs, err := model.Query[AuditLog]().OrderBy("id").Get(ctx)
	if err != nil {
		return 0, err
	}
	for i, log := range logs {
		chained := i == 0 || deref(log.PreviousHash) == logs[i-1].Hash && log.PreviousHash != nil
		expected, err := hex.DecodeString(log.Hash)
		if !chained || err != nil || !hmac.Equal(expected, hmacBytes(key, log.ChainPayload())) {
			return log.ID, nil
		}
	}
	return 0, nil
}

func hmacBytes(key, message string) []byte {
	b, _ := hex.DecodeString(hmacHex(key, message))
	return b
}
