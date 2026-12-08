package auth

import (
	"errors"
	"fmt"

	"github.com/godeploy/godeploy/pkg/contracts"
)

var (
	ErrUnauthenticated = errors.New("authentication required")
	ErrForbidden       = errors.New("forbidden")
)

// Permission identifies a discrete capability enforced across API handlers and operations.
type Permission string

const (
	PermOrgManage         Permission = "org:manage"
	PermOrgMemberManage   Permission = "org:member:manage"
	PermOrgMemberInvite   Permission = "org:member:invite"
	PermServerManage      Permission = "server:manage"
	PermServerProvision   Permission = "server:provision"
	PermServerSSHFirewall Permission = "server:ssh_firewall"
	PermProviderManage    Permission = "provider:manage"
	PermProviderView      Permission = "provider:view"
	PermProjectCreate     Permission = "project:create"
	PermProjectView       Permission = "project:view"
	PermProjectManage     Permission = "project:manage"
	PermAppView           Permission = "app:view"
	PermAppManage         Permission = "app:manage"
	PermAppDeploy         Permission = "app:deploy"
	PermSecretManage      Permission = "secret:manage"
	PermSecretReveal      Permission = "secret:reveal"
	PermSecretUseMasked   Permission = "secret:use_masked"
	PermAuditView         Permission = "audit:view"
)

// Actor represents an authenticated user and their resolved organization/project membership context.
type Actor struct {
	UserID           string
	Email            string
	DisplayName      string
	SessionID        string
	OrganizationID   string
	Role             contracts.Role
	AssignedProjects map[string]bool
}

// Scope describes the target tenant and optional resource boundary for an authorization check.
type Scope struct {
	OrganizationID string
	ProjectID      string
	TargetRole     contracts.Role
}

var rolePermissions = map[contracts.Role]map[Permission]bool{
	contracts.RoleOwner: {
		PermOrgManage:         true,
		PermOrgMemberManage:   true,
		PermOrgMemberInvite:   true,
		PermServerManage:      true,
		PermServerProvision:   true,
		PermServerSSHFirewall: true,
		PermProviderManage:    true,
		PermProviderView:      true,
		PermProjectCreate:     true,
		PermProjectView:       true,
		PermProjectManage:     true,
		PermAppView:           true,
		PermAppManage:         true,
		PermAppDeploy:         true,
		PermSecretManage:      true,
		PermSecretReveal:      true,
		PermSecretUseMasked:   true,
		PermAuditView:         true,
	},
	contracts.RoleAdmin: {
		PermOrgMemberManage:   true,
		PermOrgMemberInvite:   true,
		PermServerManage:      true,
		PermServerProvision:   true,
		PermServerSSHFirewall: true,
		PermProviderManage:    true,
		PermProviderView:      true,
		PermProjectCreate:     true,
		PermProjectView:       true,
		PermProjectManage:     true,
		PermAppView:           true,
		PermAppManage:         true,
		PermAppDeploy:         true,
		PermSecretManage:      true,
		PermSecretReveal:      true,
		PermSecretUseMasked:   true,
		PermAuditView:         true,
	},
	contracts.RoleOperator: {
		PermServerProvision:   true,
		PermServerSSHFirewall: true,
		PermProviderView:      true,
		PermProjectView:       true,
		PermProjectManage:     true,
		PermAppView:           true,
		PermAppManage:         true,
		PermAppDeploy:         true,
		PermSecretUseMasked:   true,
		PermAuditView:         true,
	},
	contracts.RoleDeveloper: {
		PermProjectView:     true,
		PermAppView:         true,
		PermAppManage:       true,
		PermAppDeploy:       true,
		PermSecretUseMasked: true,
		PermProviderView:    true,
		PermAuditView:       true,
	},
	contracts.RoleReadOnly: {
		PermProjectView:  true,
		PermAppView:      true,
		PermProviderView: true,
		PermAuditView:    true,
	},
}

// Authorize checks whether actor holds perm within scope, enforcing tenant and project boundaries.
func Authorize(actor Actor, perm Permission, scope Scope) error {
	if actor.UserID == "" || actor.SessionID == "" {
		return ErrUnauthenticated
	}
	if scope.OrganizationID == "" || actor.OrganizationID == "" || actor.OrganizationID != scope.OrganizationID {
		return fmt.Errorf("%w: organization boundary mismatch", ErrForbidden)
	}
	if !actor.Role.IsValid() {
		return fmt.Errorf("%w: invalid role", ErrForbidden)
	}
	perms := rolePermissions[actor.Role]
	if !perms[perm] {
		return fmt.Errorf("%w: role %s lacks permission %s", ErrForbidden, actor.Role, perm)
	}

	// Only an Owner may grant, modify, or revoke Owner memberships.
	if (perm == PermOrgMemberManage || perm == PermOrgMemberInvite) &&
		scope.TargetRole == contracts.RoleOwner &&
		actor.Role != contracts.RoleOwner {
		return fmt.Errorf("%w: only Owner can assign or modify Owner role", ErrForbidden)
	}

	// Developers are restricted to explicitly assigned projects for project/app operations.
	if actor.Role == contracts.RoleDeveloper && isProjectScopedPermission(perm) {
		if scope.ProjectID == "" || !actor.AssignedProjects[scope.ProjectID] {
			return fmt.Errorf("%w: developer not assigned to project %q", ErrForbidden, scope.ProjectID)
		}
	}
	return nil
}

// RequiredPermissionForOperation maps each allowlisted typed operation to its minimum RBAC permission.
func RequiredPermissionForOperation(opType contracts.OperationType) (Permission, error) {
	switch opType {
	case contracts.OpServerInspect, contracts.OpServerInstallDocker, contracts.OpNginxInstall:
		return PermServerProvision, nil
	case contracts.OpServerCreateUser, contracts.OpServerAddSSHKey, contracts.OpServerSSHPolicy, contracts.OpFirewallApply:
		return PermServerSSHFirewall, nil
	case contracts.OpGoBuild, contracts.OpRegistryPublish:
		return PermAppDeploy, nil
	case contracts.OpNginxConfigureSite, contracts.OpCertificateIssue, contracts.OpCertificateRenewTest, contracts.OpApplicationDeploy, contracts.OpApplicationRollback:
		return PermAppDeploy, nil
	case contracts.OpBackupCreate, contracts.OpBackupRestore:
		return PermAppManage, nil
	default:
		return "", fmt.Errorf("%w: operation %q is not allowlisted", ErrForbidden, opType)
	}
}

// AuthorizeOperation enforces RBAC before creating or dispatching a typed infrastructure job.
func AuthorizeOperation(actor Actor, opType contracts.OperationType, scope Scope) error {
	perm, err := RequiredPermissionForOperation(opType)
	if err != nil {
		return err
	}
	return Authorize(actor, perm, scope)
}

func isProjectScopedPermission(perm Permission) bool {
	switch perm {
	case PermProjectView, PermProjectManage, PermAppView, PermAppManage, PermAppDeploy, PermSecretUseMasked:
		return true
	default:
		return false
	}
}
