package notifications

import (
	"errors"
	"sync"
)

const (
	DefaultMaxConnsPerUser  = 8
	DefaultSubscriberBuffer = 32
)

var (
	// ErrHubClosed is returned when subscribing to a Hub that has been closed.
	ErrHubClosed = errors.New("notifications hub closed")
	// ErrTooManyConnections is returned when a user exceeds MaxPerUser active SSE streams.
	ErrTooManyConnections = errors.New("too many active notification streams for user")
)

// HubOptions configures an instance-scoped SSE broadcast Hub.
type HubOptions struct {
	MaxPerUser int
	BufSize    int
}

type subscriber struct {
	id     uint64
	userID int64
	allow  func(Notification) bool
	ch     chan Notification

	sendMu sync.Mutex
	closed bool
}

func (s *subscriber) trySend(n Notification) {
	s.sendMu.Lock()
	if !s.closed {
		select {
		case s.ch <- n:
		default:
		}
	}
	s.sendMu.Unlock()
}

func (s *subscriber) close() {
	s.sendMu.Lock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
	s.sendMu.Unlock()
}

// Subscription represents one active SSE subscriber registered on a Hub.
type Subscription struct {
	hub  *Hub
	sub  *subscriber
	once sync.Once
}

// Events returns the read-only notification channel for this subscription.
// The channel is closed when Unsubscribe or Hub.Close is called.
func (s *Subscription) Events() <-chan Notification {
	return s.sub.ch
}

// Unsubscribe detaches this subscription from the Hub and closes its channel.
// It is safe to call multiple times.
func (s *Subscription) Unsubscribe() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		s.hub.unsubscribe(s.sub)
	})
}

// Hub is an instance-scoped, thread-safe pub/sub broker for in-app notifications.
type Hub struct {
	mu         sync.RWMutex
	nextID     uint64
	subs       map[uint64]*subscriber
	perUser    map[int64]int
	closed     bool
	closeOnce  sync.Once
	maxPerUser int
	bufSize    int
}

// NewHub constructs an isolated Hub instance with bounded per-user connections
// and non-blocking subscriber buffers.
func NewHub(opts HubOptions) *Hub {
	maxPerUser := opts.MaxPerUser
	if maxPerUser <= 0 {
		maxPerUser = DefaultMaxConnsPerUser
	}
	bufSize := opts.BufSize
	if bufSize <= 0 {
		bufSize = DefaultSubscriberBuffer
	}
	return &Hub{
		subs:       make(map[uint64]*subscriber),
		perUser:    make(map[int64]int),
		maxPerUser: maxPerUser,
		bufSize:    bufSize,
	}
}

// Subscribe registers a new notification stream for userID filtered by allow.
// If allow is nil, all notifications are delivered.
func (h *Hub) Subscribe(userID int64, allow func(Notification) bool) (*Subscription, error) {
	if h == nil {
		return nil, ErrHubClosed
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, ErrHubClosed
	}
	if h.perUser[userID] >= h.maxPerUser {
		h.mu.Unlock()
		return nil, ErrTooManyConnections
	}
	h.nextID++
	sub := &subscriber{
		id:     h.nextID,
		userID: userID,
		allow:  allow,
		ch:     make(chan Notification, h.bufSize),
	}
	h.subs[sub.id] = sub
	h.perUser[userID]++
	h.mu.Unlock()

	return &Subscription{hub: h, sub: sub}, nil
}

func (h *Hub) unsubscribe(sub *subscriber) {
	h.mu.Lock()
	if _, ok := h.subs[sub.id]; ok {
		delete(h.subs, sub.id)
		if h.perUser[sub.userID] <= 1 {
			delete(h.perUser, sub.userID)
		} else {
			h.perUser[sub.userID]--
		}
	}
	h.mu.Unlock()
	sub.close()
}

// Publish broadcasts n to all active subscribers whose allow predicate returns true.
// Predicates are evaluated outside the hub lock, and sends are strictly non-blocking
// so slow consumers never stall callers.
func (h *Hub) Publish(n Notification) {
	if h == nil {
		return
	}
	h.mu.RLock()
	if h.closed || len(h.subs) == 0 {
		h.mu.RUnlock()
		return
	}
	snapshot := make([]*subscriber, 0, len(h.subs))
	for _, sub := range h.subs {
		snapshot = append(snapshot, sub)
	}
	h.mu.RUnlock()

	for _, sub := range snapshot {
		if sub.allow != nil && !sub.allow(n) {
			continue
		}
		sub.trySend(n)
	}
}

// Close permanently shuts down the Hub and closes all active subscriber channels
// so waiting SSE handlers exit immediately. Close is idempotent.
func (h *Hub) Close() {
	if h == nil {
		return
	}
	h.closeOnce.Do(func() {
		h.mu.Lock()
		h.closed = true
		snapshot := make([]*subscriber, 0, len(h.subs))
		for _, sub := range h.subs {
			snapshot = append(snapshot, sub)
		}
		clear(h.subs)
		clear(h.perUser)
		h.mu.Unlock()

		for _, sub := range snapshot {
			sub.close()
		}
	})
}
