package dbfactory_test

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/scp/internal/db"
	"github.com/free5gc/scp/internal/db/dbfactory"
	"github.com/free5gc/scp/pkg/factory"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

type fixture struct {
	ctx     context.Context
	store   db.ScpDbOperation
	mongo   *mongo.Database
	interop bool
}

func openFixture(t *testing.T, indexes bool) fixture {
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
	cfg := &factory.DbConfig{Type: "mongodb", EnsureIndexes: indexes}
	f := fixture{ctx: ctx, interop: interop}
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
	f.store, err = dbfactory.Open(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, f.store.Close(ctx)) })
	return f
}

func TestStoreContract(t *testing.T) {
	if testing.Short() {
		t.Skip("requires live databases")
	}
	for _, indexes := range []bool{false, true} {
		t.Run(fmt.Sprintf("mongodb/indexes=%t", indexes), func(t *testing.T) {
			f := openFixture(t, indexes)
			checkContract(t, f)
		})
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
	status := f.mongo.Collection("subscriptionData.authenticationData.authenticationStatus")
	count, err := status.CountDocuments(ctx, bson.M{"ueId": ueID})
	require.NoError(t, err)
	require.Equal(t, int64(1), count)
	require.NoError(t, status.FindOne(ctx, bson.M{"ueId": ueID}).Decode(&doc))
	require.Equal(t, ueID, doc["ueId"])
	require.Equal(t, false, doc["success"])
	require.Equal(t, false, doc["authRemovalInd"])
	require.Equal(t, false, doc["udrRestartInd"])
	require.Equal(t, "updated", doc["servingNetworkName"])
}
