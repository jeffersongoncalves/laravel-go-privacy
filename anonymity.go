package privacy

import (
	"context"
	"errors"
	"math"
	"strconv"

	"go.laravel.com/db"
)

// ErrInvalidK is returned when k is below 1.
var ErrInvalidK = errors.New("privacy: k must be at least 1")

// Quasi is a quasi-identifier column, optionally generalized before grouping.
type Quasi struct {
	Column     string
	Generalize func(value any) any
}

// Column is a quasi-identifier used as is.
func Column(name string) Quasi { return Quasi{Column: name} }

// Prefix keeps the first length characters (01310-100 → 013; an ISO date → its year with 4).
func (q Quasi) Prefix(length int) Quasi {
	return q.With(func(value any) any {
		if value == nil {
			return nil
		}
		runes := []rune(plain(value))
		return string(runes[:min(length, len(runes))])
	})
}

// Range buckets a number into start-end ranges of size (37 with 10 → 30-39).
func (q Quasi) Range(size int64) Quasi {
	return q.With(func(value any) any {
		var number float64
		switch v := value.(type) {
		case int64:
			number = float64(v)
		case float64:
			number = v
		case string:
			parsed, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return nil
			}
			number = parsed
		default:
			return nil
		}
		if size <= 0 {
			return nil
		}
		start := int64(math.Floor(number/float64(size))) * size
		return strconv.FormatInt(start, 10) + "-" + strconv.FormatInt(start+size-1, 10)
	})
}

// With sets any generalizer.
func (q Quasi) With(generalize func(value any) any) Quasi {
	q.Generalize = generalize
	return q
}

func (q Quasi) apply(value any) any {
	if q.Generalize == nil {
		return value
	}
	return q.Generalize(value)
}

// KAnonymity is the result of a k-anonymity measurement.
type KAnonymity struct {
	Rows int `json:"rows"`
	// Groups is the number of distinct combinations of quasi-identifier values.
	Groups int `json:"groups"`
	// K is the smallest group: the data set is k-anonymous for this k.
	K int `json:"k"`
	// RowsBelowK counts the rows in groups smaller than the target k.
	RowsBelowK int `json:"rows_below_k"`
	// L is, with a sensitive column, the fewest distinct sensitive values in a group (l-diversity).
	L *int `json:"l"`
}

// MeasureKAnonymity measures k-anonymity of table over the quasi-identifiers: every combination
// of their (generalized) values should be shared by at least k rows. With a sensitive column
// ("" = none) it also measures l-diversity.
func MeasureKAnonymity(ctx context.Context, table string, quasi []Quasi, k int, sensitive string) (KAnonymity, error) {
	if k < 1 {
		return KAnonymity{}, ErrInvalidK
	}
	columns := make([]string, 0, len(quasi)+1)
	for _, q := range quasi {
		columns = append(columns, q.Column)
	}
	if sensitive != "" {
		columns = append(columns, sensitive)
	}
	// ponytail: loads the selected columns of every row; fine off-peak, page it for huge tables.
	rows, err := records(ctx, db.Table(table).Select(columns...))
	if err != nil {
		return KAnonymity{}, err
	}
	counts := map[string]int{}
	values := map[string]map[string]bool{}
	for _, row := range rows {
		generalized := make([]any, len(quasi))
		for i, q := range quasi {
			generalized[i] = q.apply(row[q.Column])
		}
		group := jsonText(generalized)
		counts[group]++
		if sensitive != "" {
			if values[group] == nil {
				values[group] = map[string]bool{}
			}
			values[group][jsonText(row[sensitive])] = true
		}
	}
	result := KAnonymity{Rows: len(rows), Groups: len(counts)}
	for group, count := range counts {
		if result.K == 0 || count < result.K {
			result.K = count
		}
		if count < k {
			result.RowsBelowK += count
		}
		if sensitive != "" && (result.L == nil || len(values[group]) < *result.L) {
			l := len(values[group])
			result.L = &l
		}
	}
	return result, nil
}
