package lockdiff

import (
	"context"

	"github.com/akhilkinnera01/douse/internal/model"
)

// Track every advisory result used in the baseline search, not just the
// chosen release. Partial failures and privacy exclusions can coexist with
// successful lookups for a single change.
type osvCoverage struct {
	answered, unavailable, skippedPrivate, skippedUnknown bool
}

func (c *osvCoverage) record(status model.OSVStatus) {
	switch status {
	case model.OSVAnswered:
		c.answered = true
	case model.OSVUnavailable:
		c.unavailable = true
	case model.OSVSkippedPrivate:
		c.skippedPrivate = true
	case model.OSVSkippedUnknown:
		c.skippedUnknown = true
	}
}

func (c osvCoverage) status() model.OSVStatus {
	switch {
	case c.unavailable:
		return model.OSVUnavailable
	case c.skippedPrivate:
		return model.OSVSkippedPrivate
	case c.skippedUnknown:
		return model.OSVSkippedUnknown
	case c.answered:
		return model.OSVAnswered
	default:
		return ""
	}
}

type baselineOSVLookups struct {
	osvCoverage
	opts         Options
	targetOrigin PackageOrigin
}

func (b *baselineOSVLookups) lookup(ctx context.Context, doc *packumentDoc, pkg, ver string) (string, model.OSVStatus) {
	if b.opts.OSVClient == nil {
		return "", model.OSVDisabled
	}
	if !ShouldQueryOSV(b.targetOrigin, b.opts.OSVPublicService, b.opts.OSVIncludePrivate) {
		status := skippedOSVStatus(b.targetOrigin)
		b.record(status)
		return "", status
	}
	origin := ClassifyPackageOrigin(doc.Versions[ver].Tarball)
	if !ShouldQueryOSV(origin, b.opts.OSVPublicService, b.opts.OSVIncludePrivate) {
		status := skippedOSVStatus(origin)
		b.record(status)
		return "", status
	}
	id, status := lockdiffBaselineMalware(ctx, b.opts.OSVClient, pkg, ver)
	b.record(status)
	return id, status
}
