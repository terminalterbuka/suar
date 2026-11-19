package terminal

import "sync"

// frame is one outbound WebSocket message waiting in the queue.
type frame struct {
	data   []byte
	binary bool
}

// outputQueue is the bounded FIFO every outbound frame travels through.
// A single writer goroutine dequeues, so frame order — terminal data,
// then exit, then closed — is preserved exactly as produced. Producers
// (the PTY reader and control paths) block while the queue is at its
// byte limit: that is the backpressure that keeps a slow client from
// ballooning memory, and it propagates into the SSH window.
//
// closeSend makes enqueue fail fast and dequeue drain remaining frames
// then report done; a dead writer must keep draining (discarding) so
// producers never block forever.
type outputQueue struct {
	limit int

	mu       sync.Mutex
	notEmpty *sync.Cond
	notFull  *sync.Cond
	frames   []frame
	bytes    int
	closed   bool
}

func newOutputQueue(limit int) *outputQueue {
	q := &outputQueue{limit: limit}
	q.notEmpty = sync.NewCond(&q.mu)
	q.notFull = sync.NewCond(&q.mu)
	return q
}

// enqueue adds one frame, blocking until it fits or the queue is
// closed. It reports false when the queue was closed (frame dropped).
func (q *outputQueue) enqueue(f frame) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(f.data) > q.limit-q.bytes && !q.closed {
		q.notFull.Wait()
	}
	if q.closed {
		return false
	}
	q.frames = append(q.frames, f)
	q.bytes += len(f.data)
	q.notEmpty.Signal()
	return true
}

// dequeue blocks for the next frame. It reports false once the queue is
// closed and fully drained.
func (q *outputQueue) dequeue() (frame, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.frames) == 0 && !q.closed {
		q.notEmpty.Wait()
	}
	if len(q.frames) == 0 {
		return frame{}, false
	}
	f := q.frames[0]
	q.frames = q.frames[1:]
	q.bytes -= len(f.data)
	q.notFull.Signal()
	return f, true
}

// closeSend closes the send side. Enqueue fails afterwards; dequeue
// reports done after draining what is already queued.
func (q *outputQueue) closeSend() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.closed = true
	q.notEmpty.Broadcast()
	q.notFull.Broadcast()
}
