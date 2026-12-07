package httpapi

import "time"

// SetStreamCheckInterval lets tests shorten the stream's session re-check; it returns a restore func.
func SetStreamCheckInterval(d time.Duration) func() {
	old := streamCheckInterval
	streamCheckInterval = d
	return func() { streamCheckInterval = old }
}
