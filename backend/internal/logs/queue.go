package logs

import "sync"

type frame struct {
	data []byte
}

// frameQueue is a bounded FIFO of serialized JSON text frames.
// Producers block when maxFrames frames are queued until a frame is dequeued
// or closeSend is called.
type frameQueue struct {
	maxFrames int

	mu       sync.Mutex
	notEmpty *sync.Cond
	notFull  *sync.Cond
	frames   []frame
	closed   bool
}

func newFrameQueue(maxFrames int) *frameQueue {
	if maxFrames < 1 {
		maxFrames = 1
	}
	q := &frameQueue{maxFrames: maxFrames}
	q.notEmpty = sync.NewCond(&q.mu)
	q.notFull = sync.NewCond(&q.mu)
	return q
}

func (q *frameQueue) enqueue(f frame) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.frames) >= q.maxFrames && !q.closed {
		q.notFull.Wait()
	}
	if q.closed {
		return false
	}
	q.frames = append(q.frames, f)
	q.notEmpty.Signal()
	return true
}

func (q *frameQueue) dequeue() (frame, bool) {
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
	q.notFull.Signal()
	return f, true
}

func (q *frameQueue) closeSend() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return
	}
	q.closed = true
	q.notEmpty.Broadcast()
	q.notFull.Broadcast()
}
