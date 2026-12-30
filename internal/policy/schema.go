package policy

import (
	"fmt"

	"github.com/cedar-policy/cedar-go"
)

// SchemaVersion is the current supported Aether Cedar policy schema version.
const SchemaVersion = 1

// ValidatePolicy parses a Cedar policy source string and validates its schema version.
//
// NOTE: cedar-go provides policy parsing and evaluation; full static typechecking
// against a Cedar JSON schema is not yet enforced by cedar-go, so entity types
// and action-to-resource mappings are also validated at request time.
func ValidatePolicy(schemaVersion int, id, source string) (*cedar.Policy, error) {
	if schemaVersion != SchemaVersion {
		return nil, ErrUnsupportedSchemaVersion
	}
	if id == "" || source == "" {
		return nil, ErrInvalidPolicy
	}

	list, err := cedar.NewPolicyListFromBytes(id, []byte(source))
	if err != nil || len(list) != 1 {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}
	return list[0], nil
}
