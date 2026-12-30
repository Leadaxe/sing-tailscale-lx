package tailnetlock

import (
	"slices"

	"github.com/sagernet/sing-tailscale/key"
)

type SignedNode struct {
	Key       key.NodePublic
	Signature []byte
}

func (a *Authority) VerifyNodes(self SignedNode, peers []SignedNode) (map[key.NodePublic]bool, error) {
	state := a.active.Load()
	if state == nil {
		return nil, nil
	}
	type generation struct {
		key   key.NodePublic
		depth int
	}
	rejected := make(map[key.NodePublic]bool)
	rotations := make(map[string][]generation)
	for _, peer := range peers {
		chain, err := state.trust.verifyNode(peer.Key, peer.Signature)
		if err != nil {
			rejected[peer.Key] = true
			continue
		}
		for _, old := range chain.previous {
			rejected[old] = true
		}
		if chain.owner != "" {
			rotations[chain.owner] = append(rotations[chain.owner], generation{peer.Key, len(chain.previous)})
		}
	}
	for _, group := range rotations {
		group = slices.DeleteFunc(group, func(g generation) bool { return rejected[g.key] })
		if len(group) < 2 {
			continue
		}
		slices.SortFunc(group, func(a, b generation) int { return b.depth - a.depth })
		if group[0].depth != group[1].depth {
			group = group[1:]
		}
		for _, g := range group {
			rejected[g.key] = true
		}
	}
	_, err := state.trust.verifyNode(self.Key, self.Signature)
	return rejected, err
}
