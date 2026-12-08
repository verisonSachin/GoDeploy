package contracts

// ServerState represents the lifecycle state of a managed VPS.
type ServerState string

const (
	ServerStatePending      ServerState = "Pending"
	ServerStateConnecting   ServerState = "Connecting"
	ServerStateProvisioning ServerState = "Provisioning"
	ServerStateReady        ServerState = "Ready"
	ServerStateDegraded     ServerState = "Degraded"
	ServerStateOffline      ServerState = "Offline"
	ServerStateRemoving     ServerState = "Removing"
	ServerStateError        ServerState = "Error"
)

// IsValid reports whether s is a defined server lifecycle state.
func (s ServerState) IsValid() bool {
	switch s {
	case ServerStatePending,
		ServerStateConnecting,
		ServerStateProvisioning,
		ServerStateReady,
		ServerStateDegraded,
		ServerStateOffline,
		ServerStateRemoving,
		ServerStateError:
		return true
	default:
		return false
	}
}

// JobState represents the execution state of a durable operation job.
type JobState string

const (
	JobStateQueued    JobState = "Queued"
	JobStateRunning   JobState = "Running"
	JobStateSucceeded JobState = "Succeeded"
	JobStateFailed    JobState = "Failed"
	JobStateCancelled JobState = "Cancelled"
	JobStateUnknown   JobState = "Unknown"
)

// IsValid reports whether s is a defined job state.
func (s JobState) IsValid() bool {
	switch s {
	case JobStateQueued,
		JobStateRunning,
		JobStateSucceeded,
		JobStateFailed,
		JobStateCancelled,
		JobStateUnknown:
		return true
	default:
		return false
	}
}

// IsTerminal reports whether the job has reached a final state.
func (s JobState) IsTerminal() bool {
	switch s {
	case JobStateSucceeded, JobStateFailed, JobStateCancelled, JobStateUnknown:
		return true
	default:
		return false
	}
}

// DeploymentState represents the release lifecycle of an application deployment.
type DeploymentState string

const (
	DeploymentStateQueued            DeploymentState = "Queued"
	DeploymentStatePreparing         DeploymentState = "Preparing"
	DeploymentStateBuilding          DeploymentState = "Building"
	DeploymentStatePublishing        DeploymentState = "Publishing"
	DeploymentStatePulling           DeploymentState = "Pulling"
	DeploymentStateStarting          DeploymentState = "Starting"
	DeploymentStateHealthChecking    DeploymentState = "Health Checking"
	DeploymentStateSuccessful        DeploymentState = "Successful"
	DeploymentStateBuildFailed       DeploymentState = "Build Failed"
	DeploymentStateDeployFailed      DeploymentState = "Deploy Failed"
	DeploymentStateHealthCheckFailed DeploymentState = "Health Check Failed"
	DeploymentStateCancelled         DeploymentState = "Cancelled"
)

// IsValid reports whether s is a defined deployment state.
func (s DeploymentState) IsValid() bool {
	switch s {
	case DeploymentStateQueued,
		DeploymentStatePreparing,
		DeploymentStateBuilding,
		DeploymentStatePublishing,
		DeploymentStatePulling,
		DeploymentStateStarting,
		DeploymentStateHealthChecking,
		DeploymentStateSuccessful,
		DeploymentStateBuildFailed,
		DeploymentStateDeployFailed,
		DeploymentStateHealthCheckFailed,
		DeploymentStateCancelled:
		return true
	default:
		return false
	}
}

// Role represents an organization/project RBAC role.
type Role string

const (
	RoleOwner     Role = "Owner"
	RoleAdmin     Role = "Admin"
	RoleOperator  Role = "Operator"
	RoleDeveloper Role = "Developer"
	RoleReadOnly  Role = "Read-only"
)

// IsValid reports whether r is a defined RBAC role.
func (r Role) IsValid() bool {
	switch r {
	case RoleOwner, RoleAdmin, RoleOperator, RoleDeveloper, RoleReadOnly:
		return true
	default:
		return false
	}
}
