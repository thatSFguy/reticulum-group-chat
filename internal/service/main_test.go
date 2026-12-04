package service

import (
	"os"
	"testing"

	"github.com/thatSFguy/reticulum-go/rns"
)

// TestMain drops the RNS 1.6.2 stamp difficulties to test levels for
// every test in this package.
//
// Since reticulum-go tracks RNS 1.6.2, every announce we build carries a
// §4.7 destination stamp ground to 25 bits (seconds of every core, per
// identity), and every link we open grinds a §6.1.1 link-request stamp
// at the peer's cost or LRCost 12.5. Tests here build announces through
// the real Service path and mint fresh identities freely, so without
// this they spend their time grinding — and under -race a 12.5-bit link
// stamp outruns the library's 15s LinkStampTimeout. Lowering both sides
// together keeps enforcement ON (our builder and our validator agree on
// the test difficulty), so tests still exercise the enforced path rather
// than a disabled one. Production code never calls these.
func TestMain(m *testing.M) {
	rns.SetAnnounceStampDifficultyForTesting(6, 6)
	rns.SetDefaultLinkCostForTesting(4)
	os.Exit(m.Run())
}
