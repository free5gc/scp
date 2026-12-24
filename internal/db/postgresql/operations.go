package postgresql

import (
	"context"

	"github.com/free5gc/scp/internal/db"
)

func (s *store) PutAuthenticationStatus(ctx context.Context, ueID string, event *db.AuthenticationStatus) error {
	doc, err := event.Document(ueID)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO subscription_authentication_status (ue_id, doc)
		VALUES ($1, $2::jsonb)
		ON CONFLICT (ue_id) DO UPDATE SET doc = subscription_authentication_status.doc || EXCLUDED.doc`, ueID, doc)
	return err
}
