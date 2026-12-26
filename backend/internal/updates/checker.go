package updates

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	DefaultReleaseEndpointURL = "https://api.github.com/repos/terminalterbuka/suar/releases/latest"
	DefaultCacheTTL           = 12 * time.Hour
	DefaultErrorCacheTTL      = 10 * time.Minute
	DefaultHTTPTimeout        = 5 * time.Second
	maxUpstreamBodyBytes      = 64 * 1024

	StatusUpToDate        = "up_to_date"
	StatusUpdateAvailable = "update_available"
	StatusDisabled        = "disabled"
	StatusError           = "error"
)

// UpdateStatus is the admin-only payload returned by GET /api/v1/system/update-status.
type UpdateStatus struct {
	Enabled         bool       `json:"enabled"`
	Status          string     `json:"status"`
	CurrentVersion  string     `json:"currentVersion"`
	LatestVersion   string     `json:"latestVersion,omitempty"`
	ReleaseURL      string     `json:"releaseUrl,omitempty"`
	PublishedAt     string     `json:"publishedAt,omitempty"`
	UpdateAvailable bool       `json:"updateAvailable"`
	CheckedAt       *time.Time `json:"checkedAt,omitempty"`
	Error           string     `json:"error,omitempty"`
}

// CheckerConfig configures an instance-scoped GitHub release Checker.
type CheckerConfig struct {
	Enabled        bool
	CurrentVersion string
	EndpointURL    string
	CacheTTL       time.Duration
	ErrorCacheTTL  time.Duration
	HTTPTimeout    time.Duration
	HTTPClient     *http.Client
	Now            func() time.Time
}

type inFlightCheck struct {
	done   chan struct{}
	result UpdateStatus
}

// Checker queries GitHub Releases for the latest Suar version with positive/negative
// caching and single-flight request coalescing.
type Checker struct {
	enabled        bool
	currentVersion string
	endpointURL    string
	cacheTTL       time.Duration
	errorCacheTTL  time.Duration
	httpTimeout    time.Duration
	client         *http.Client
	now            func() time.Time

	mu       sync.Mutex
	hasCache bool
	cached   UpdateStatus
	cachedAt time.Time
	inFlight *inFlightCheck

	// Test hook invoked outside the mutex when a caller joins an in-flight fetch.
	onSingleFlightJoin func()
}

// NewChecker creates an isolated Checker instance.
func NewChecker(cfg CheckerConfig) *Checker {
	endpoint := strings.TrimSpace(cfg.EndpointURL)
	if endpoint == "" {
		endpoint = DefaultReleaseEndpointURL
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = DefaultCacheTTL
	}
	errTTL := cfg.ErrorCacheTTL
	if errTTL <= 0 {
		errTTL = DefaultErrorCacheTTL
	}
	httpTimeout := cfg.HTTPTimeout
	if httpTimeout <= 0 {
		httpTimeout = DefaultHTTPTimeout
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: httpTimeout}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Checker{
		enabled:        cfg.Enabled,
		currentVersion: NormalizeVersion(cfg.CurrentVersion),
		endpointURL:    endpoint,
		cacheTTL:       cacheTTL,
		errorCacheTTL:  errTTL,
		httpTimeout:    httpTimeout,
		client:         client,
		now:            nowFn,
	}
}

// Check returns the current update status, using the cache when fresh and
// coalescing concurrent upstream fetches via single-flight.
func (c *Checker) Check(ctx context.Context) UpdateStatus {
	if c == nil || !c.enabled {
		cur := ""
		if c != nil {
			cur = c.currentVersion
		}
		return UpdateStatus{
			Enabled:        false,
			Status:         StatusDisabled,
			CurrentVersion: cur,
		}
	}

	c.mu.Lock()
	now := c.now().UTC()
	if c.hasCache {
		ttl := c.cacheTTL
		if c.cached.Status == StatusError {
			ttl = c.errorCacheTTL
		}
		if now.Sub(c.cachedAt) < ttl {
			res := cloneStatus(c.cached)
			c.mu.Unlock()
			return res
		}
	}

	if c.inFlight != nil {
		call := c.inFlight
		hook := c.onSingleFlightJoin
		c.mu.Unlock()
		if hook != nil {
			hook()
		}
		select {
		case <-call.done:
			return cloneStatus(call.result)
		case <-ctx.Done():
			checked := c.now().UTC()
			return UpdateStatus{
				Enabled:        true,
				Status:         StatusError,
				CurrentVersion: c.currentVersion,
				CheckedAt:      &checked,
				Error:          "update check canceled",
			}
		}
	}

	call := &inFlightCheck{done: make(chan struct{})}
	c.inFlight = call
	c.mu.Unlock()

	res := c.fetchLatest()

	c.mu.Lock()
	c.cached = res
	c.cachedAt = c.now().UTC()
	c.hasCache = true
	call.result = res
	c.inFlight = nil
	close(call.done)
	c.mu.Unlock()

	return cloneStatus(res)
}

type githubLatestRelease struct {
	TagName     string `json:"tag_name"`
	HTMLURL     string `json:"html_url"`
	PublishedAt string `json:"published_at"`
}

func (c *Checker) fetchLatest() UpdateStatus {
	checkedAt := c.now().UTC()
	baseErr := UpdateStatus{
		Enabled:        true,
		Status:         StatusError,
		CurrentVersion: c.currentVersion,
		CheckedAt:      &checkedAt,
		Error:          "unable to reach release endpoint",
	}

	reqCtx, cancel := context.WithTimeout(context.Background(), c.httpTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.endpointURL, nil)
	if err != nil {
		return baseErr
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	uaVersion := c.currentVersion
	if uaVersion == "" {
		uaVersion = "dev"
	}
	req.Header.Set("User-Agent", "Suar/"+uaVersion)

	resp, err := c.client.Do(req)
	if err != nil {
		return baseErr
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		baseErr.Error = "release endpoint returned an unexpected status"
		return baseErr
	}

	limited := io.LimitReader(resp.Body, maxUpstreamBodyBytes)
	var payload githubLatestRelease
	if err := json.NewDecoder(limited).Decode(&payload); err != nil {
		baseErr.Error = "invalid release metadata response"
		return baseErr
	}

	latest := NormalizeVersion(payload.TagName)
	if _, ok := ParseSemver(latest); !ok {
		baseErr.Error = "invalid release version format"
		return baseErr
	}

	releaseURL := sanitizeReleaseURL(payload.HTMLURL)
	updateAvail := IsNewerVersion(c.currentVersion, latest)
	status := StatusUpToDate
	if updateAvail {
		status = StatusUpdateAvailable
	}

	return UpdateStatus{
		Enabled:         true,
		Status:          status,
		CurrentVersion:  c.currentVersion,
		LatestVersion:   latest,
		ReleaseURL:      releaseURL,
		PublishedAt:     strings.TrimSpace(payload.PublishedAt),
		UpdateAvailable: updateAvail,
		CheckedAt:       &checkedAt,
	}
}

func sanitizeReleaseURL(raw string) string {
	u := strings.TrimSpace(raw)
	if strings.HasPrefix(u, "https://github.com/") {
		return u
	}
	return ""
}

func cloneStatus(in UpdateStatus) UpdateStatus {
	out := in
	if in.CheckedAt != nil {
		t := *in.CheckedAt
		out.CheckedAt = &t
	}
	return out
}
