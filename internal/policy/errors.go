package policy

import "errors"

var (
	// ErrInvalidRequest is returned when an authorization request is malformed.
	ErrInvalidRequest = errors.New("policy: invalid authorization request")

	// ErrUnknownPrincipalType is returned when a principal type is not in the Aether schema.
	ErrUnknownPrincipalType = errors.New("policy: unknown principal type")

	// ErrUnknownResourceType is returned when a resource type is not in the Aether schema.
	ErrUnknownResourceType = errors.New("policy: unknown resource type")

	// ErrUnknownAction is returned when an action is not in the Aether schema.
	ErrUnknownAction = errors.New("policy: unknown action")

	// ErrInvalidActionResource is returned when an action is not valid for the target resource type.
	ErrInvalidActionResource = errors.New("policy: action not valid for resource type")

	// ErrInvalidPolicy is returned when a Cedar policy fails syntax or schema validation.
	ErrInvalidPolicy = errors.New("policy: invalid policy")

	// ErrUnsupportedSchemaVersion is returned when a policy targets an unsupported schema version.
	ErrUnsupportedSchemaVersion = errors.New("policy: unsupported schema version")

	// ErrPolicyNotFound is returned when a requested policy ID does not exist.
	ErrPolicyNotFound = errors.New("policy: not found")

	// ErrPolicyAlreadyExists is returned when creating a policy with an existing ID.
	ErrPolicyAlreadyExists = errors.New("policy: already exists")

	// ErrPolicyVersionConflict is returned when updating a policy with a stale version.
	ErrPolicyVersionConflict = errors.New("policy: version conflict")

	// ErrVaultSealed is returned when an operation is blocked because the vault is sealed.
	ErrVaultSealed = errors.New("policy: vault is sealed")
)
