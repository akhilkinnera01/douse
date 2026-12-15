//go:build !unix

package store

// fsyncDir does nothing outside Unix. On Windows os.File.Sync fails for a
// directory, so a rename there is as durable as the file system makes it.
func fsyncDir(string) error { return nil }
