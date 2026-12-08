package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/godeploy/godeploy/internal/operations"
	"github.com/godeploy/godeploy/pkg/contracts"
)

func (s *APIServer) completeDeploymentOperation(ctx context.Context, op operations.Operation, result contracts.OperationResult) error {
	if s.deploymentSvc == nil {
		return nil
	}
	deployment, err := s.deploymentSvc.GetByOperation(ctx, op.ID)
	if err != nil {
		return err
	}
	if isDeploymentTerminal(deployment.State) {
		return nil
	}
	if op.State == contracts.JobStateSucceeded {
		imageRef := strings.TrimPrefix(result.Summary, "image_ref=")
		if imageRef == result.Summary || imageRef == "" {
			_, _ = s.deploymentSvc.Transition(ctx, deployment.OrganizationID, deployment.ID, contracts.DeploymentStateDeployFailed, "agent did not report the resolved image digest")
			return fmt.Errorf("successful deployment result did not contain its immutable image reference")
		}
		if err := s.deploymentSvc.SetImageRef(ctx, deployment.OrganizationID, deployment.ID, imageRef); err != nil {
			return err
		}
		for _, next := range []contracts.DeploymentState{
			contracts.DeploymentStatePulling,
			contracts.DeploymentStateStarting,
			contracts.DeploymentStateHealthChecking,
			contracts.DeploymentStateSuccessful,
		} {
			if _, err := s.deploymentSvc.Transition(ctx, deployment.OrganizationID, deployment.ID, next, ""); err != nil {
				return err
			}
		}
		return nil
	}

	switch op.State {
	case contracts.JobStateCancelled:
		_, err = s.deploymentSvc.Transition(ctx, deployment.OrganizationID, deployment.ID, contracts.DeploymentStateCancelled, result.ErrorMessage)
		return err
	case contracts.JobStateFailed:
		if result.ErrorCode == "health_check_failed" {
			for _, next := range []contracts.DeploymentState{
				contracts.DeploymentStatePulling,
				contracts.DeploymentStateStarting,
				contracts.DeploymentStateHealthChecking,
				contracts.DeploymentStateHealthCheckFailed,
			} {
				if _, err := s.deploymentSvc.Transition(ctx, deployment.OrganizationID, deployment.ID, next, result.ErrorMessage); err != nil {
					return err
				}
			}
			return nil
		}
		_, err = s.deploymentSvc.Transition(ctx, deployment.OrganizationID, deployment.ID, contracts.DeploymentStateDeployFailed, result.ErrorMessage)
		return err
	default:
		return nil
	}
}

func isDeploymentTerminal(state contracts.DeploymentState) bool {
	switch state {
	case contracts.DeploymentStateSuccessful, contracts.DeploymentStateBuildFailed,
		contracts.DeploymentStateDeployFailed, contracts.DeploymentStateHealthCheckFailed,
		contracts.DeploymentStateCancelled:
		return true
	default:
		return false
	}
}
