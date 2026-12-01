package proxy

import (
	"context"
	"errors"
	"net/http"
	"regexp"

	"github.com/akhilkinnera01/capgate/internal/model"
)

var dependencyName = regexp.MustCompile(`^(?:@[A-Za-z0-9_~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9_~-][A-Za-z0-9._~-]*$`)

// Look up package age only for edges added by an upgrade. The ordinary
// authenticated packument cache shares these reads with installation requests.
func (s *Server) checkDependencyHistory(ctx context.Context, d *model.DeltaReport, next *model.Fingerprint, h http.Header) error {
	const maxLookups = 128
	if len(d.AddedRegistryDependencies) > maxLookups {
		return &httpStatusError{code: http.StatusBadGateway, msg: "too many new registry dependencies to verify in one upgrade"}
	}
	for _, name := range d.AddedRegistryDependencies {
		if err := ctx.Err(); err != nil {
			return err
		}
		target := next.RegistryDependencies[name]
		if len(target) > 214 || !dependencyName.MatchString(target) {
			return &httpStatusError{code: http.StatusBadGateway, msg: "invalid registry dependency name"}
		}
		meta, err := s.getOrFetchPackument(ctx, target, h)
		if err != nil {
			var upstream *httpStatusError
			if errors.As(err, &upstream) && upstream.code == http.StatusNotFound {
				d.YoungDependencies = append(d.YoungDependencies, name)
				continue
			}
			if s.cfg.FailMode == FailClosed {
				return &httpStatusError{code: http.StatusServiceUnavailable, msg: "registry dependency history unavailable"}
			}
			d.UnverifiedDependencies = append(d.UnverifiedDependencies, name)
			continue
		}
		established, dated := false, false
		for _, release := range meta.versions {
			if !release.publishedAt.IsZero() {
				dated = true
			}
			if publishedOutsideWindow(release.publishedAt) {
				established = true
				break
			}
		}
		if !established {
			if len(meta.versions) > 0 && !dated {
				d.UnverifiedDependencies = append(d.UnverifiedDependencies, name)
			} else {
				d.YoungDependencies = append(d.YoungDependencies, name)
			}
		}
	}
	return nil
}
