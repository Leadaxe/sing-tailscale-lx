package controlclient

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/sagernet/sing-tailscale/control"
)

func TestHealthPatches(t *testing.T) {
	var state healthState
	for i, step := range []struct {
		update string
		want   []string
	}{
		{`{}`, nil},
		{`{"Health":["old"],"DisplayMessages":{"b":{"Title":"B","Text":"text"},"a":{"Title":"A"}}}`, []string{"old", "A", "B: text"}},
		{`{"KeepAlive":true}`, []string{"old", "A", "B: text"}},
		{`{"Health":[],"DisplayMessages":{"a":null}}`, []string{"B: text"}},
		{`{"DisplayMessages":{"*":null,"c":{"Text":"c"}}}`, []string{"c"}},
	} {
		var response mapResponse
		if err := json.Unmarshal([]byte(step.update), &response); err != nil {
			t.Fatal(err)
		}
		if got := state.apply(&response.healthResponse); !slices.Equal(got, step.want) {
			t.Fatalf("step %d: %q, want %q", i, got, step.want)
		}
	}
}

func TestLockedOutWarning(t *testing.T) {
	network := &control.NetworkMap{Health: []string{"old"}}
	warnLockedOut(network, nil)
	warnLockedOut(network, errors.New("no signature"))
	if !slices.Equal(network.Health, []string{"old", "locked out by Tailnet Lock: no signature"}) {
		t.Fatalf("%q", network.Health)
	}
}
