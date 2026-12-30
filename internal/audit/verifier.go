package audit

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
)

// Verify loads all audit records in sequence order, validates sequence continuity,
// previous-MAC linkage, and HMAC-SHA-256 integrity, and checks against any
// configured external CheckpointStore.
func (m *Manager) Verify(ctx context.Context) (VerificationResult, error) {
	if err := ctx.Err(); err != nil {
		return VerificationResult{}, err
	}

	records, err := m.repo.ListOrdered(ctx)
	if err != nil {
		return VerificationResult{Valid: false, FailureReason: "storage read error"}, err
	}

	expectedPrev := make([]byte, sha256.Size)
	var expectedSeq uint64 = 1
	var lastHead []byte

	for _, rec := range records {
		if rec.Sequence != expectedSeq {
			return VerificationResult{
				Valid:          false,
				CheckedRecords: int(expectedSeq - 1),
				FailedSequence: rec.Sequence,
				FailureReason:  "sequence discontinuity",
			}, ErrIntegrityFailed
		}

		if rec.Event.SchemaVersion != SchemaVersion {
			return VerificationResult{
				Valid:          false,
				CheckedRecords: int(expectedSeq - 1),
				FailedSequence: rec.Sequence,
				FailureReason:  "unsupported schema version",
			}, ErrUnsupportedSchema
		}

		if !bytes.Equal(rec.PreviousMAC, expectedPrev) {
			return VerificationResult{
				Valid:          false,
				CheckedRecords: int(expectedSeq - 1),
				FailedSequence: rec.Sequence,
				FailureReason:  "previous MAC mismatch",
			}, ErrIntegrityFailed
		}

		key, err := m.keys.KeyByID(ctx, rec.MACKeyID)
		if err != nil || len(key) == 0 {
			return VerificationResult{
				Valid:          false,
				CheckedRecords: int(expectedSeq - 1),
				FailedSequence: rec.Sequence,
				FailureReason:  "missing MAC key",
			}, ErrMissingMACKey
		}

		expectedMAC := computeChainMAC(key, rec.Sequence, rec.PreviousMAC, rec.Event.CanonicalBytes())
		if !hmac.Equal(rec.CurrentMAC, expectedMAC) {
			return VerificationResult{
				Valid:          false,
				CheckedRecords: int(expectedSeq - 1),
				FailedSequence: rec.Sequence,
				FailureReason:  "MAC verification failed",
			}, ErrIntegrityFailed
		}

		expectedPrev = rec.CurrentMAC
		lastHead = rec.CurrentMAC
		expectedSeq++
	}

	lastSeq := expectedSeq - 1

	if m.checkpoints != nil {
		cp, err := m.checkpoints.LoadCheckpoint(ctx)
		if err == nil && cp.Sequence > 0 {
			cpKey, kErr := m.keys.KeyByID(ctx, cp.MACKeyID)
			if kErr != nil || len(cpKey) == 0 {
				return VerificationResult{
					Valid:          false,
					CheckedRecords: len(records),
					LastSequence:   lastSeq,
					FailureReason:  "missing checkpoint MAC key",
				}, ErrMissingMACKey
			}
			expectedCPMAC := computeCheckpointMAC(cpKey, cp.Sequence, cp.ChainHead)
			if !hmac.Equal(cp.MAC, expectedCPMAC) {
				return VerificationResult{
					Valid:          false,
					CheckedRecords: len(records),
					LastSequence:   lastSeq,
					FailureReason:  "invalid checkpoint MAC",
				}, ErrCheckpointMismatch
			}
			if lastSeq < cp.Sequence {
				return VerificationResult{
					Valid:          false,
					CheckedRecords: len(records),
					LastSequence:   lastSeq,
					FailureReason:  "database truncated or rolled back behind checkpoint",
				}, ErrCheckpointRollback
			}
			if !bytes.Equal(records[cp.Sequence-1].CurrentMAC, cp.ChainHead) {
				return VerificationResult{
					Valid:          false,
					CheckedRecords: len(records),
					LastSequence:   lastSeq,
					FailedSequence: cp.Sequence,
					FailureReason:  "checkpoint chain head mismatch",
				}, ErrCheckpointMismatch
			}
		}
	}

	return VerificationResult{
		Valid:          true,
		CheckedRecords: len(records),
		LastSequence:   lastSeq,
		ChainHead:      lastHead,
	}, nil
}
