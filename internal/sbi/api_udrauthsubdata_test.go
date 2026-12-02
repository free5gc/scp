package sbi

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/free5gc/scp/internal/db"
	"github.com/free5gc/scp/internal/sbi/processor"
	"github.com/free5gc/scp/pkg/factory"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

type statusTestApp struct {
	scp
	proc *processor.Processor
}

func (app statusTestApp) Processor() *processor.Processor { return app.proc }

type statusTestStore struct {
	db.ScpDbOperation
	document map[string]any
}

func (store statusTestStore) PutAuthenticationStatus(
	_ context.Context, ueID string, status *db.AuthenticationStatus,
) error {
	doc, err := status.Document(ueID)
	if err == nil {
		maps.Copy(store.document, doc)
	}
	return err
}

func TestAuthenticationStatusOptionalFlags(t *testing.T) {
	store := statusTestStore{document: make(map[string]any)}
	proc, err := processor.NewProcessor(nil, store)
	require.NoError(t, err)
	srv := Server{scp: statusTestApp{proc: proc}}
	engine := gin.New()
	applyEndpoints(engine.Group(factory.NudrDRUriPrefix), srv.getUdrAuthSubsDataEndpoints())
	path := factory.NudrDRUriPrefix + "/subscription-data/test-ue/authentication-data/authentication-status"
	put := func(body string) {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPut, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		engine.ServeHTTP(rec, req)
		require.Equal(t, http.StatusNoContent, rec.Code)
	}

	put(`{"success":true,"authRemovalInd":true,"udrRestartInd":true}`)
	put(`{"success":false}`)
	require.Equal(t, "test-ue", store.document["ueId"])
	require.Equal(t, false, store.document["success"])
	require.Equal(t, true, store.document["authRemovalInd"])
	require.Equal(t, true, store.document["udrRestartInd"])
	put(`{"success":true,"authRemovalInd":false,"udrRestartInd":false}`)
	require.Equal(t, false, store.document["authRemovalInd"])
	require.Equal(t, false, store.document["udrRestartInd"])
}
