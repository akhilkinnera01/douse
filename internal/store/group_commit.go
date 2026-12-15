package store

import (
	"errors"
	"sync"
)

// batchRequest is a write that waits in a groupCommit queue for its result.
type batchRequest interface {
	doneChan() chan error
}

func (r *pendingDecisionWrite) doneChan() chan error { return r.done }
func (r *pendingAuditAppend) doneChan() chan error   { return r.done }

var (
	// errLeadNextBatch is sent to a queued request, in place of its result,
	// to make its caller lead the next batch. Callers never return it.
	errLeadNextBatch = errors.New("store: lead the next batch")
	// errBatchPanicked is the result of every write in a batch that panicked:
	// whether the write reached the disk is unknown.
	errBatchPanicked = errors.New("store: the write batch panicked before it finished")
)

// groupCommit coalesces concurrent writes into batches. A caller that finds
// no batch in flight leads: it takes every queued request, its own among
// them, as one batch, and hands each request its result. It then passes the
// lead to the first request queued while the batch ran, so that no caller
// waits for batches after its own. Its fields are guarded by mu.
type groupCommit[R batchRequest] struct {
	mu       sync.Mutex
	queue    []R
	flushing bool
}

// commit queues req and returns its result, after leading a batch when req's
// caller is to lead. beforeBatch, when set, runs before the leader takes the
// batch, and run writes the batch and returns one result for each request.
func (g *groupCommit[R]) commit(req R, beforeBatch func(), run func([]R) []error) error {
	g.mu.Lock()
	g.queue = append(g.queue, req)
	if g.flushing {
		g.mu.Unlock()
		if err := <-req.doneChan(); err != errLeadNextBatch {
			return err
		}
		// req is still queued: the batch that its caller leads holds it.
	} else {
		g.flushing = true
		g.mu.Unlock()
	}
	g.lead(beforeBatch, run)
	return <-req.doneChan()
}

// lead runs one batch and passes the lead on. If the batch panics, every
// request in it gets errBatchPanicked and the lead passes on as the panic
// goes on, so that the other callers neither wait forever nor block every
// later write.
func (g *groupCommit[R]) lead(beforeBatch func(), run func([]R) []error) {
	if beforeBatch != nil {
		beforeBatch()
	}
	g.mu.Lock()
	batch := g.queue
	g.queue = nil
	g.mu.Unlock()

	finished := false
	defer func() {
		if !finished {
			for _, req := range batch {
				req.doneChan() <- errBatchPanicked
			}
		}
		g.mu.Lock()
		if len(g.queue) > 0 {
			g.queue[0].doneChan() <- errLeadNextBatch
		} else {
			g.flushing = false
		}
		g.mu.Unlock()
	}()
	errs := run(batch)
	for i, req := range batch {
		req.doneChan() <- errs[i]
	}
	finished = true
}
