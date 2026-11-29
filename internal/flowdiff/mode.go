package flowdiff

import (
	"fmt"
	"strings"
)

// Mode is how flow findings take part in a policy decision.
type Mode string

const (
	// ModeOff skips the flow diff entirely.
	ModeOff Mode = "off"
	// ModeShadow computes findings and records them in the delta and the
	// audit log without changing any decision. It is the default until the
	// rules pass their calibration gates.
	ModeShadow Mode = "shadow"
	// ModeWarn turns a decision with Tier 1 or Tier 2 findings into
	// ALLOW_WARN at least.
	ModeWarn Mode = "warn"
	// ModeEnforce quarantines on Tier 1 findings and warns on Tier 2.
	ModeEnforce Mode = "enforce"
)

// ParseMode validates a mode name. The empty string is the default,
// ModeShadow.
func ParseMode(raw string) (Mode, error) {
	switch m := Mode(strings.ToLower(strings.TrimSpace(raw))); m {
	case "":
		return ModeShadow, nil
	case ModeOff, ModeShadow, ModeWarn, ModeEnforce:
		return m, nil
	}
	return "", fmt.Errorf("flowdiff: invalid mode %q (want off, shadow, warn or enforce)", raw)
}
