package service

import (
	"context"
	"fmt"

	"github.com/stefanofoti/arcanum/arcanum/internal/crypto"
)

// rewrapBatch is the number of rows one transaction moves; it keeps the
// transaction far below the role's 2-second limit (section 6.8).
const rewrapBatch = 100

// RewrapKeys moves the data keys of rows that are not on the active master
// key to it (section 4.7, rotation step 2). Only the 32-byte data keys are
// written; tokens are not re-encrypted. It starts by itself whenever rows use
// another version, runs in small batches and returns when none is left, or
// when the rows left cannot be moved (they are logged, and tried again at the
// next round).
func (s *Service) RewrapKeys(ctx context.Context) error {
	active := s.keys.ActiveVersion()
	total := 0
	for {
		moved, failed, err := s.st.Rewrap(ctx, active, rewrapBatch, func(id string, version int, wrapped []byte) ([]byte, int, error) {
			// The wrap binds the data key to the row id only (section 4.7).
			return s.keys.RewrapDataKey(crypto.RowRef{ID: id}, version, wrapped)
		})
		if err != nil {
			return fmt.Errorf("re-wrap: %w", err)
		}
		total += moved
		if failed > 0 {
			s.log.Error("data keys that cannot be re-wrapped: is a master-key version missing?", "rows", failed, "active", active)
		}
		if moved == 0 {
			break
		}
	}
	if total > 0 {
		s.log.Info("data keys re-wrapped", "rows", total, "active_master_key", active)
	}
	return nil
}

// KeyStatus is the number of rows per master-key version: the progress of a
// rotation (`arcanum admin keys status`, WP 2.10b; the metric of section 9.10).
func (s *Service) KeyStatus(ctx context.Context) (map[int]int, error) {
	return s.st.Repo().RowsPerKeyVersion(ctx)
}
