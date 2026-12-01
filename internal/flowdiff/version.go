package flowdiff

// Version is the flow summary format version. Bump it whenever a change to
// extraction or identity rules would make an old summary disagree with a new
// one about the same package, so Diff never reports the change itself as new
// destinations.
const Version = 1
