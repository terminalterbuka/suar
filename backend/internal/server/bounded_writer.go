package server

import "sync"

// BoundedWriter is a fixed-capacity sink shared by every command of one
// collector. Excess bytes are consumed and discarded so the SSH copy loop
// never blocks, while memory stays bounded.
type BoundedWriter struct {
	mu        sync.Mutex
	buf       []byte
	n         int
	truncated bool
}

func NewBoundedWriter(capacity int) *BoundedWriter {
	return &BoundedWriter{buf: make([]byte, capacity)}
}

// Write never reports a short write: callers (and x/crypto/ssh) see all bytes
// accepted. An empty write is a no-op and cannot set truncation.
func (w *BoundedWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	room := len(w.buf) - w.n
	if room <= 0 {
		w.truncated = true
		return len(p), nil
	}
	if len(p) > room {
		copy(w.buf[w.n:], p[:room])
		w.n = len(w.buf)
		w.truncated = true
		return len(p), nil
	}
	copy(w.buf[w.n:w.n+len(p)], p)
	w.n += len(p)
	return len(p), nil
}

// Mark returns the current write offset, i.e. the start of the next segment.
func (w *BoundedWriter) Mark() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n
}

// Segment returns the bytes written since start as a zero-copy view whose
// capacity equals its length, so append cannot overwrite the shared buffer.
// The view is read-only by contract and valid only while the budget lives.
func (w *BoundedWriter) Segment(start int) []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	if start < 0 || start > w.n {
		return nil
	}
	return w.buf[start:w.n:w.n]
}

func (w *BoundedWriter) Truncated() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.truncated
}

func (w *BoundedWriter) Len() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n
}

// OutputBudget owns the two writer instances for one collector.
type OutputBudget struct {
	Stdout *BoundedWriter
	Stderr *BoundedWriter
}

func NewOutputBudget(capacity int) *OutputBudget {
	return &OutputBudget{
		Stdout: NewBoundedWriter(capacity),
		Stderr: NewBoundedWriter(capacity),
	}
}

func (b *OutputBudget) Truncated() bool {
	return b.Stdout.Truncated() || b.Stderr.Truncated()
}
