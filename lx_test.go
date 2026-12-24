package tailscale

import (
	"errors"
	"slices"
	"testing"
)

func TestWarningsKeyRejection(t *testing.T) {
	snapshot := &Snapshot{keyRejection: errors.New("registration rejected: invalid key")}
	if warnings := snapshot.Warnings(); !slices.Equal(warnings, []string{"auth key rejected: registration rejected: invalid key"}) {
		t.Fatalf("%q", warnings)
	}
	if warnings := new(Snapshot).Warnings(); len(warnings) != 0 {
		t.Fatalf("%q", warnings)
	}
}
