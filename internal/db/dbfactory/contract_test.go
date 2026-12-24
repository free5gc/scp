package dbfactory_test

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/scp/internal/db"
	"github.com/free5gc/scp/internal/db/dbfactory"
	"github.com/free5gc/scp/pkg/factory"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

type fixture struct {
	ctx     context.Context
	store   db.ScpDbOperation
	mongo   *mongo.Database
	pg      *pgx.Conn
	interop bool
}

func openFixture(t *testing.T, backend string, indexes bool) fixture {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	namespace := os.Getenv("FREE5GC_DB_TEST_NAMESPACE")
	interop := namespace != ""
	if namespace == "" {
		namespace = fmt.Sprintf("db45_%s_%d", "scp", time.Now().UnixNano())
	}
	require.Regexp(t, regexp.MustCompile(`^db45_[a-z0-9_]{1,48}$`), namespace)
	if indexes {
		namespace += "_idx"
	}
	cfg := &factory.DbConfig{Type: backend, EnsureIndexes: indexes}
	f := fixture{ctx: ctx, interop: interop}
	switch backend {
	case "mongodb":
		uri := os.Getenv("FREE5GC_TEST_MONGODB_URL")
		if uri == "" {
			t.Skip("set FREE5GC_TEST_MONGODB_URL to run MongoDB contracts")
		}
		client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, client.Disconnect(ctx)) })
		f.mongo = client.Database(namespace)
		if !interop {
			t.Cleanup(func() { require.NoError(t, f.mongo.Drop(ctx)) })
		}
		cfg.Mongodb = &factory.MongoDB{Name: namespace, Url: uri}
	case "postgresql":
		uri := os.Getenv("FREE5GC_TEST_POSTGRESQL_URL")
		if uri == "" {
			t.Skip("set FREE5GC_TEST_POSTGRESQL_URL to run PostgreSQL contracts")
		}
		parsed, err := url.Parse(uri)
		require.NoError(t, err)
		params := parsed.Query()
		require.Empty(t, params.Get("search_path"), "contract suite manages its own search path")
		conn, err := pgx.Connect(ctx, uri)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, conn.Close(ctx)) })
		_, err = conn.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+namespace)
		require.NoError(t, err)
		if !interop {
			t.Cleanup(func() {
				_, err := conn.Exec(ctx, "DROP SCHEMA "+namespace+" CASCADE")
				require.NoError(t, err)
			})
		}
		_, err = conn.Exec(ctx, "SET search_path TO "+namespace)
		require.NoError(t, err)
		f.pg = conn
		params.Set("search_path", namespace)
		parsed.RawQuery = params.Encode()
		cfg.Postgresql = &factory.PostgresqlConfig{URL: parsed.String()}
	}
	var err error
	f.store, err = dbfactory.Open(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.store.Close(ctx)) })
	return f
}

func TestStoreContract(t *testing.T) {
	if testing.Short() {
		t.Skip("requires live databases")
	}
	for _, backend := range []string{"mongodb", "postgresql"} {
		for _, indexes := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/indexes=%t", backend, indexes), func(t *testing.T) {
				f := openFixture(t, backend, indexes)
				checkContract(t, f)
			})
		}
	}
}

func checkContract(t *testing.T, f fixture) {
	ctx, store := f.ctx, f.store
	const ueID = "imsi-208930000000024"
	event := &db.AuthenticationStatus{
		Udm_UEAU_AuthEvent: models.Udm_UEAU_AuthEvent{
			NfInstanceId: "test-nf", Success: true, ServingNetworkName: "test-network",
		},
		AuthRemovalInd: new(true), UdrRestartInd: new(true),
	}
	var workers sync.WaitGroup
	for i := 0; i < 12; i++ {
		workers.Go(func() {
			if err := store.PutAuthenticationStatus(ctx, ueID, event); err != nil {
				t.Errorf("concurrent upsert: %v", err)
			}
		})
	}
	workers.Wait()
	latest := *event
	latest.ServingNetworkName = "updated"
	latest.Success = false
	latest.AuthRemovalInd = new(false)
	latest.UdrRestartInd = new(false)
	require.NoError(t, store.PutAuthenticationStatus(ctx, ueID, &latest))
	var doc map[string]any
	if f.mongo != nil {
		status := f.mongo.Collection("subscriptionData.authenticationData.authenticationStatus")
		count, err := status.CountDocuments(ctx, bson.M{"ueId": ueID})
		require.NoError(t, err)
		require.Equal(t, int64(1), count)
		require.NoError(t, status.FindOne(ctx, bson.M{"ueId": ueID}).Decode(&doc))
	} else {
		const query = "SELECT doc FROM subscription_authentication_status WHERE ue_id=$1"
		require.NoError(t, f.pg.QueryRow(ctx, query, ueID).Scan(&doc))
	}
	require.Equal(t, ueID, doc["ueId"])
	require.Equal(t, false, doc["success"])
	require.Equal(t, false, doc["authRemovalInd"])
	require.Equal(t, false, doc["udrRestartInd"])
	require.Equal(t, "updated", doc["servingNetworkName"])
}
