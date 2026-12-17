package triage

import (
	"fmt"
	"strings"
	"sync"
)

// Registry maintains the set of available pluggable triage checks.
type Registry struct {
	mu     sync.RWMutex
	checks map[CheckID]Check
	order  []CheckID
}

// NewRegistry returns an empty check registry.
func NewRegistry() *Registry {
	return &Registry{
		checks: make(map[CheckID]Check),
	}
}

// NewDefaultRegistry returns a registry pre-populated with Suar's built-in
// non-root triage checks: dmesg, bruteforce, and failed_services.
func NewDefaultRegistry() *Registry {
	reg := NewRegistry()
	for _, chk := range []Check{
		NewDmesgCheck(),
		NewBruteforceCheck(),
		NewFailedServicesCheck(),
	} {
		if err := reg.Register(chk); err != nil {
			panic(err)
		}
	}
	return reg
}

// Register adds a check implementation to the registry.
func (r *Registry) Register(c Check) error {
	if c == nil {
		return fmt.Errorf("%w: check must not be nil", ErrInvalidInput)
	}
	desc := c.Descriptor()
	id := CheckID(strings.ToLower(strings.TrimSpace(string(desc.ID))))
	if id == "" {
		return fmt.Errorf("%w: check id must not be empty", ErrInvalidInput)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.checks[id]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateCheck, id)
	}
	r.checks[id] = c
	r.order = append(r.order, id)
	return nil
}

// List returns descriptors for all registered checks in registration order.
func (r *Registry) List() []CheckDescriptor {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]CheckDescriptor, 0, len(r.order))
	for _, id := range r.order {
		out = append(out, r.checks[id].Descriptor())
	}
	return out
}

// Resolve selects checks matching requested IDs, or all registered checks when
// requested is empty. Unknown check IDs return ErrInvalidInput.
func (r *Registry) Resolve(requested []string) ([]Check, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if len(requested) == 0 {
		out := make([]Check, 0, len(r.order))
		for _, id := range r.order {
			out = append(out, r.checks[id])
		}
		return out, nil
	}

	seen := make(map[CheckID]struct{}, len(requested))
	out := make([]Check, 0, len(requested))
	for _, raw := range requested {
		id := CheckID(strings.ToLower(strings.TrimSpace(raw)))
		if id == "" {
			return nil, fmt.Errorf("%w: empty check id", ErrInvalidInput)
		}
		chk, ok := r.checks[id]
		if !ok {
			return nil, fmt.Errorf("%w: unknown check %q", ErrInvalidInput, raw)
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, chk)
	}
	return out, nil
}
