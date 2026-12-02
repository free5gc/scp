package mongodb

import (
	"context"
	"errors"
	"fmt"

	"github.com/free5gc/scp/internal/db"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

type store struct {
	client *mongo.Client
	status *mongo.Collection
}

var _ db.ScpDbOperation = (*store)(nil)

func Open(ctx context.Context, name, uri string, indexes bool) (db.ScpDbOperation, error) {
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri))
	if err != nil {
		return nil, fmt.Errorf("connect MongoDB: %w", err)
	}
	s := &store{
		client: client,
		status: client.Database(name).Collection("subscriptionData.authenticationData.authenticationStatus"),
	}
	if err := client.Ping(ctx, nil); err != nil {
		return nil, errors.Join(fmt.Errorf("ping MongoDB: %w", err), s.Close(context.Background()))
	}
	if indexes {
		if _, err := s.status.Indexes().CreateOne(ctx, mongo.IndexModel{Keys: bson.D{{Key: "ueId", Value: 1}}}); err != nil {
			return nil, errors.Join(fmt.Errorf("create MongoDB indexes: %w", err), s.Close(context.Background()))
		}
	}
	return s, nil
}

func (s *store) Close(ctx context.Context) error { return s.client.Disconnect(ctx) }

func (s *store) PutAuthenticationStatus(ctx context.Context, ueID string, event *db.AuthenticationStatus) error {
	doc, err := event.Document(ueID)
	if err != nil {
		return err
	}
	filter := bson.M{"ueId": ueID}
	// Keep existing MongoDB IDs and reserve a stable ID for new concurrent upserts.
	update := bson.M{"$set": doc, "$setOnInsert": bson.M{"_id": "auth-status:" + ueID}}
	_, err = s.status.UpdateOne(ctx, filter, update, options.Update().SetUpsert(true))
	if mongo.IsDuplicateKeyError(err) {
		result, retryErr := s.status.UpdateOne(ctx, filter, bson.M{"$set": doc})
		if retryErr == nil && result.MatchedCount == 1 {
			return nil
		}
	}
	return err
}
