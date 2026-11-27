// Package singleflight provides duplicate function call suppression so
// concurrent requests for the same key share a single in-flight execution.
package singleflight

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"runtime/debug"
	"sync"
)

var errGoexit = errors.New("singleflight: runtime.Goexit was called")

// PanicError wraps a recovered panic value and stack trace from a coalesced
// function call so waiting goroutines fail cleanly without deadlocking.
type PanicError struct {
	Value any
	Stack []byte
}

// Error implements the error interface.
func (p *PanicError) Error() string {
	return fmt.Sprintf("singleflight panic: %v\n\n%s", p.Value, p.Stack)
}

// Unwrap returns an error if the panicked value implements error.
func (p *PanicError) Unwrap() error {
	err, _ := p.Value.(error)
	return err
}

type call struct {
	wg  sync.WaitGroup
	val any
	err error

	dups int
}

// Group represents a class of work and forms a namespace in which units of
// work can be executed with duplicate suppression.
type Group struct {
	mu sync.Mutex
	m  map[string]*call
}

// Do executes and returns the results of the given function, making sure that
// only one execution is in-flight for a given key at a time. If a duplicate
// comes in, the duplicate caller waits for the original to complete and
// receives the same results. The return value shared indicates whether v was
// given to multiple callers.
//
// If fn panics or calls runtime.Goexit, the panic is recovered into a *PanicError
// (or error) and returned to all callers so waiting goroutines never deadlock.
func (g *Group) Do(key string, fn func() (any, error)) (val any, err error, shared bool) {
	g.mu.Lock()
	if g.m == nil {
		g.m = make(map[string]*call)
	}
	if c, ok := g.m[key]; ok {
		c.dups++
		g.mu.Unlock()
		c.wg.Wait()

		return c.val, c.err, true
	}

	c := new(call)
	c.wg.Add(1)
	g.m[key] = c
	g.mu.Unlock()

	g.doCall(c, key, fn)

	g.mu.Lock()
	shared = c.dups > 0
	g.mu.Unlock()

	return c.val, c.err, shared
}

// Forget tells the singleflight to forget about a key. Future calls to Do for
// this key will call the function rather than waiting for an earlier call to
// complete.
func (g *Group) Forget(key string) {
	g.mu.Lock()
	delete(g.m, key)
	g.mu.Unlock()
}

func (g *Group) doCall(c *call, key string, fn func() (any, error)) {
	normalReturn := false
	recovered := false

	defer func() {
		if !normalReturn && !recovered {
			c.err = errGoexit
		}

		g.mu.Lock()
		if g.m[key] == c {
			delete(g.m, key)
		}
		g.mu.Unlock()

		c.wg.Done()
	}()

	func() {
		defer func() {
			if r := recover(); r != nil {
				recovered = true
				c.err = &PanicError{
					Value: r,
					Stack: trimStack(debug.Stack()),
				}
			}
		}()

		c.val, c.err = fn()
		normalReturn = true
	}()
}

func trimStack(stack []byte) []byte {
	if idx := bytes.Index(stack, []byte("\nruntime/debug.Stack()")); idx >= 0 {
		if next := bytes.IndexByte(stack[idx+1:], '\n'); next >= 0 {
			return bytes.TrimSpace(stack[idx+1+next+1:])
		}
	}
	return bytes.TrimSpace(stack)
}

// DoTyped is a generic convenience wrapper around Group.Do.
func DoTyped[T any](g *Group, key string, fn func() (T, error)) (T, error, bool) {
	val, err, shared := g.Do(key, func() (any, error) {
		return fn()
	})
	if err != nil {
		var zero T
		return zero, err, shared
	}
	typed, ok := val.(T)
	if !ok && val != nil {
		var zero T
		return zero, fmt.Errorf("singleflight: unexpected result type %T", val), shared
	}
	return typed, nil, shared
}

// Keep runtime imported for Goexit documentation/symmetry if needed.
var _ = runtime.Gosched
