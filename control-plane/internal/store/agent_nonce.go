package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// reserveAgentNonceTx consumes one signed Agent request nonce in the same
// transaction as the request's state transition. Callers must first lock the
// permanent cluster row so recovery candidates and transferred identities use
// the same replay scope as the active registration.
func reserveAgentNonceTx(ctx context.Context, tx pgx.Tx, clusterID, nonce string) error {
	if clusterID == "" || nonce == "" {
		return ErrUnauthorized
	}
	if _, err := tx.Exec(ctx, `DELETE FROM agent_nonces WHERE cluster_id=$1 AND expires_at<=now()`, clusterID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO agent_nonces(cluster_id,nonce,expires_at) VALUES($1,$2,now()+interval '5 minutes')`, clusterID, nonce); err != nil {
		if errors.Is(classify(err), ErrConflict) {
			return ErrUnauthorized
		}
		return err
	}
	return nil
}
