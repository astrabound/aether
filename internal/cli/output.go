package cli

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/astrabound/aether/pkg/client"
)

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writeStatusTable(w io.Writer, h client.HealthResponse) {
	fmt.Fprintln(w, "Aether Vault Status")
	fmt.Fprintln(w)
	fmt.Fprintf(w, "Initialized: %v\n", h.Initialized)
	fmt.Fprintf(w, "Sealed:      %v\n", h.Sealed)
	fmt.Fprintf(w, "Status:      %s\n", h.Status)
}
