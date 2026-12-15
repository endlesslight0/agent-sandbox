package applecontainer

import "time"

// SetNetworkPacing shortens the wait for a parallel network create.
func SetNetworkPacing(poll, settle time.Duration) (restore func()) {
	p, s := networkPoll, networkSettle
	networkPoll, networkSettle = poll, settle
	return func() { networkPoll, networkSettle = p, s }
}

// NetworkTimeoutError exposes the hang diagnostic.
var NetworkTimeoutError = func(args []string) error { return networkTimeoutError(args) }
