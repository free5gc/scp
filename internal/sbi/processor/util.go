package processor

import (
	"context"
	"net/http"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/scp/internal/db"
	"github.com/free5gc/scp/internal/logger"
)

const (
	ERR_MANDATORY_ABSENT = "Mandatory type is absent"
	ERR_MISS_CONDITION   = "Miss condition"
	ERR_VALUE_INCORRECT  = "Unexpected value is received"
)

type ConfirmationResourceURI string

const (
	ConfirmationResourceURI_5_G_AKA     ConfirmationResourceURI = "/5g-aka-confirmation"
	ConfirmationResourceURI_EAP_SESSION ConfirmationResourceURI = "/eap-session"
)

type AuthProcedureInfo struct {
	AuthSubsData         models.Udr_DR_AuthenticationSubscription
	ServingNetworkName   string
	AuthenticationVector models.Udm_UEAU_AuthenticationVector
}

func (p *Processor) CreateAuthenticationStatusProcedure(
	ctx context.Context,
	ueID string,
	authEvent db.AuthenticationStatus,
) *HandlerResponse {
	if p.store == nil {
		return response(http.StatusServiceUnavailable, &models.ProblemDetails{
			Status: http.StatusServiceUnavailable,
			Cause:  "SYSTEM_FAILURE",
			Detail: "SCP authentication status database is not configured",
		})
	}
	if err := p.store.PutAuthenticationStatus(ctx, ueID, &authEvent); err != nil {
		logger.DetectorLog.Errorf("store authentication status: %v", err)
		return response(http.StatusInternalServerError, &models.ProblemDetails{
			Status: http.StatusInternalServerError,
			Cause:  "SYSTEM_FAILURE",
			Detail: "store authentication status failed",
		})
	}
	return &HandlerResponse{Status: http.StatusNoContent}
}
