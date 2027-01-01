package controlclient

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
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

// The warning comes and goes with the state of the lock; nothing of it stays in
// the stream of maps.
func TestLockWarning(t *testing.T) {
	const unchecked = "Tailnet Lock signatures cannot be checked, unsigned nodes are not filtered out"
	stream := new(mapStream)
	first := &mapResponse{healthResponse: healthResponse{Health: &[]string{"old"}}}
	for i, step := range []struct {
		lock *lockInfo
		head string
		err  error
		want []string
	}{
		{nil, "", nil, []string{"old"}},
		{&lockInfo{Disabled: true}, "", nil, []string{"old"}},
		{&lockInfo{Head: "a"}, "", nil, []string{"old", unchecked}},
		{&lockInfo{Head: "a"}, "a", nil, []string{"old"}},
		{&lockInfo{Head: "a"}, "a", errors.New("no signature"), []string{"old", "locked out by Tailnet Lock: no signature"}},
		{&lockInfo{Head: "a"}, "a", nil, []string{"old"}},
	} {
		network := stream.apply(first)
		first = new(mapResponse)
		warnLock(network, step.lock, step.head, step.err)
		if !slices.Equal(network.Health, step.want) {
			t.Fatalf("step %d: %q, want %q", i, network.Health, step.want)
		}
	}
}
