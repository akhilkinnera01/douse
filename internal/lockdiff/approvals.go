package lockdiff

import "github.com/akhilkinnera01/douse/internal/approvals"

// headApproval returns the project approval for the head release of c. It
// is looked up by the SHA-512 that the head lockfile pins for the release:
// npm verifies the tarball it installs against that digest, and online
// lockdiff verifies the tarball it inspects against it, so an approval of
// that digest covers what is installed. A release whose lockfile entry pins
// no SHA-512 has no digest to approve.
func headApproval(c Change, opts Options) approvals.Resolution {
	rec, notes := opts.Approvals.Lookup(c.Package, c.NextVersion, c.NextSHA512, opts.Now())
	return approvals.Resolution{Approval: rec, Notes: notes}
}

// withoutApprovedScript returns c as its lockfile checks see it once an
// approval covers its head tarball. The approval was given for that exact
// tarball, install script included, so the script it adds is no longer a
// finding. The other lockfile findings stand: an integrity mutation, a
// source outside the registry or a missing integrity hash is about the
// lockfile, not about the reviewed tarball.
func withoutApprovedScript(c Change) Change {
	c.InstallScriptAdded = false
	return c
}
