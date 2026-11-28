package store

import "time"

const (
	fileLockTimeout   = 5 * time.Second
	fileLockRetryWait = 5 * time.Millisecond
)
