package policy

import "context"

const Namespace = "Aether"

// Principal types in the Aether Cedar schema.
const (
	PrincipalUser     = "User"
	PrincipalWorkload = "Workload"
	PrincipalService  = "Service"
)

// Resource types in the Aether Cedar schema.
const (
	ResourceSecret = "Secret"
	ResourcePolicy = "Policy"
	ResourceVault  = "Vault"
)

// Actions in the Aether Cedar schema.
const (
	ActionReadSecret   = "ReadSecret"
	ActionWriteSecret  = "WriteSecret"
	ActionDeleteSecret = "DeleteSecret"
	ActionListSecrets  = "ListSecrets"
	ActionReadPolicy   = "ReadPolicy"
	ActionManagePolicy = "ManagePolicy"
	ActionManageVault  = "ManageVault"
)

var validPrincipals = map[string]bool{
	PrincipalUser:     true,
	PrincipalWorkload: true,
	PrincipalService:  true,
}

var validResources = map[string]bool{
	ResourceSecret: true,
	ResourcePolicy: true,
	ResourceVault:  true,
}

var actionAllowedResources = map[string]map[string]bool{
	ActionReadSecret:   {ResourceSecret: true},
	ActionWriteSecret:  {ResourceSecret: true},
	ActionDeleteSecret: {ResourceSecret: true},
	ActionListSecrets:  {ResourceSecret: true},
	ActionReadPolicy:   {ResourcePolicy: true},
	ActionManagePolicy: {ResourcePolicy: true},
	ActionManageVault:  {ResourceVault: true},
}

// EntityRef identifies a Cedar principal or resource.
type EntityRef struct {
	Type string
	ID   string
}

// Request represents an authorization query.
type Request struct {
	Namespace string
	Principal EntityRef
	Action    string
	Resource  EntityRef
	Context   map[string]any
}

// Decision represents the result of an authorization evaluation.
type Decision struct {
	Allowed          bool
	Reason           string
	MatchingPolicies []string
}

// Authorizer evaluates authorization requests.
type Authorizer interface {
	Authorize(ctx context.Context, req Request) (Decision, error)
}

// ValidateRequest checks that req uses known Aether types, actions, and
// valid action-to-resource mappings.
func ValidateRequest(req Request) error {
	if req.Principal.ID == "" || req.Resource.ID == "" || req.Action == "" {
		return ErrInvalidRequest
	}
	if !validPrincipals[req.Principal.Type] {
		return ErrUnknownPrincipalType
	}
	if !validResources[req.Resource.Type] {
		return ErrUnknownResourceType
	}
	allowed, ok := actionAllowedResources[req.Action]
	if !ok {
		return ErrUnknownAction
	}
	if !allowed[req.Resource.Type] {
		return ErrInvalidActionResource
	}
	return nil
}
