// Package conclusion assembles and (de)serializes verification conclusions,
// the frozen output of a verification run. This is the "结论模块发布"
// business package.
package conclusion

import (
	"encoding/json"
	"time"

	"task259-rpkivalid/internal/model"
)

// BuildPayload assembles the conclusion payload from verification results and
// derives the overall verdict (valid only if every announcement is valid).
func BuildPayload(snapshotID string, moment time.Time, results []model.AuthorizationResult) (model.VerificationPayload, error) {
	verdict := "valid"
	for _, r := range results {
		if !r.Valid {
			verdict = "invalid"
			break
		}
	}
	return model.VerificationPayload{
		SnapshotID: snapshotID,
		Verdict:    verdict,
		Moment:     moment.UTC().Format(time.RFC3339),
		Results:    results,
	}, nil
}

// MarshalPayload serializes a payload to JSON for storage.
func MarshalPayload(p model.VerificationPayload) (string, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ParsePayload deserializes a stored payload.
func ParsePayload(s string) (model.VerificationPayload, error) {
	var p model.VerificationPayload
	if err := json.Unmarshal([]byte(s), &p); err != nil {
		return model.VerificationPayload{}, err
	}
	return p, nil
}
