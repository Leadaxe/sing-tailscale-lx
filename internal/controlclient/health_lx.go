package controlclient

import (
	"maps"
	"slices"

	"github.com/sagernet/sing-tailscale/control"
)

// lx: the warnings the control server sends with the map. Health is the list
// of older servers: absent keeps it, empty clears it. DisplayMessages is a
// patch keyed by ID: null removes a message, "*": null removes them all.

type healthResponse struct {
	Health          *[]string
	DisplayMessages map[string]*displayMessage
}

type displayMessage struct {
	Title string
	Text  string
}

type healthState struct {
	health   []string
	messages map[string]*displayMessage
}

func (h *healthState) apply(update *healthResponse) []string {
	if update.Health != nil {
		h.health = *update.Health
	}
	if len(update.DisplayMessages) > 0 {
		if message, all := update.DisplayMessages["*"]; all && message == nil || h.messages == nil {
			h.messages = make(map[string]*displayMessage)
		}
		for id, message := range update.DisplayMessages {
			if message == nil {
				delete(h.messages, id)
			} else {
				h.messages[id] = message
			}
		}
	}
	warnings := slices.Clone(h.health)
	for _, id := range slices.Sorted(maps.Keys(h.messages)) {
		message := h.messages[id]
		switch {
		case message.Title == "":
			warnings = append(warnings, message.Text)
		case message.Text == "":
			warnings = append(warnings, message.Title)
		default:
			warnings = append(warnings, message.Title+": "+message.Text)
		}
	}
	return warnings
}

// warnLock adds to the warnings of this map what is wrong with Tailnet Lock.
// Upstream writes it to the log only, and the node is running: without the
// authority (head is empty) with every peer, signed or not.
func warnLock(network *control.NetworkMap, lock *lockInfo, head string, err error) {
	warning := ""
	switch {
	case err != nil:
		warning = "locked out by Tailnet Lock: " + err.Error()
	case lock != nil && !lock.Disabled && head == "":
		warning = "Tailnet Lock signatures cannot be checked, unsigned nodes are not filtered out"
	default:
		return
	}
	network.Health = append(slices.Clone(network.Health), warning)
}
