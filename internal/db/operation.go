package db

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/free5gc/openapi/models"
)

type ScpDbOperation interface {
	PutAuthenticationStatus(ctx context.Context, ueID string, event *AuthenticationStatus) error
	Close(context.Context) error
}

// AuthenticationStatus retains field presence for optional flags on a status PUT.
type AuthenticationStatus struct {
	models.Udm_UEAU_AuthEvent
	AuthRemovalInd *bool `json:"authRemovalInd,omitempty"`
	UdrRestartInd  *bool `json:"udrRestartInd,omitempty"`
}

func (event *AuthenticationStatus) Document(ueID string) (map[string]any, error) {
	if event == nil {
		return nil, errors.New("authentication event is required")
	}
	payload, err := json.Marshal(event)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(payload, &doc); err != nil {
		return nil, err
	}
	doc["ueId"] = ueID
	// Success is a required field, even when false.
	doc["success"] = event.Success
	return doc, nil
}
