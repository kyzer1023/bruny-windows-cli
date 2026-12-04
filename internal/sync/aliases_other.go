//go:build !windows

package sync

type pullAliases struct{}

func readPullAliases(_, _ string, _ *Listing, _ *matcher) (pullAliases, error) {
	return pullAliases{}, nil
}

func (pullAliases) checkPlan(plan) error { return nil }
