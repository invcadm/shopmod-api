package main

// device_sets.go -- process-level mobile device identities ("sets").
//
// Each process picks one set at startup and keeps using it for every card until
// the fixed TTL expires; then it advances to the next set in a shuffled bag
// (random order, every set reused once per cycle, no immediate repeat). Sets are
// shared immutable fingerprints only: every card still gets its own HTTP client
// and cookie jar.
//
// Honesty boundary: raw HTTP can only carry the UA, low-entropy client hints
// and Accept-Language. Viewport, WebGL, fonts, touch capabilities and gesture
// traces do not travel on the wire; they are stored for browser/CDP emulation
// and validation (see verify/devtools and /debug/device).

import (
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/bogdanfinn/tls-client/profiles"
)

//go:embed device-sets.json
var deviceSetsJSON []byte

// DeviceSetsFile is the top-level JSON document of device-sets.json.
type DeviceSetsFile struct {
	SchemaVersion int         `json:"schema_version"`
	Sets          []DeviceSet `json:"sets"`
}

// DeviceSet is one complete, internally consistent mobile identity.
type DeviceSet struct {
	ID       string       `json:"id"`
	Label    string       `json:"label"`
	Vendor   string       `json:"vendor"`
	Device   DeviceInfo   `json:"device"`
	Browser  BrowserInfo  `json:"browser"`
	Locale   LocaleInfo   `json:"locale"`
	Screen   ScreenInfo   `json:"screen"`
	Hardware HardwareInfo `json:"hardware"`
	Fonts    []string     `json:"fonts"`
	Touch    TouchInfo    `json:"touch"`

	sha string // canonical SHA-256 of the set (computed at load)
}

type DeviceInfo struct {
	Model           string `json:"model"`
	MarketingName   string `json:"marketing_name"`
	OS              string `json:"os"`
	OSVersion       string `json:"os_version"`
	PlatformVersion string `json:"platform_version"`
	FormFactor      string `json:"form_factor"`
	SoC             string `json:"soc"`
	RAMGB           int    `json:"ram_gb"`
}

type BrowserInfo struct {
	Family         string        `json:"family"`
	Major          int           `json:"major"`
	UAVersion      string        `json:"ua_version"`
	TLSProfile     string        `json:"tls_profile"`
	UserAgent      string        `json:"user_agent"`
	Accept         string        `json:"accept"`
	AcceptLanguage string        `json:"accept_language"`
	AcceptEncoding string        `json:"accept_encoding"`
	UserAgentData  UserAgentData `json:"user_agent_data"`
	ClientHints    ClientHints   `json:"client_hints"`
}

type BrandVersion struct {
	Brand   string `json:"brand"`
	Version string `json:"version"`
}

type UserAgentData struct {
	Brands          []BrandVersion `json:"brands"`
	Mobile          bool           `json:"mobile"`
	Platform        string         `json:"platform"`
	PlatformVersion string         `json:"platform_version"`
	Model           string         `json:"model"`
	Architecture    string         `json:"architecture"`
	Bitness         string         `json:"bitness"`
	FormFactors     []string       `json:"form_factors"`
}

type ClientHints struct {
	SendHighEntropy bool              `json:"send_high_entropy"`
	LowEntropy      map[string]string `json:"low_entropy"`
}

type LocaleInfo struct {
	Language  string   `json:"language"`
	Languages []string `json:"languages"`
	Timezone  string   `json:"timezone"`
}

type ScreenInfo struct {
	PhysicalWidth  int     `json:"physical_width"`
	PhysicalHeight int     `json:"physical_height"`
	DPR            float64 `json:"dpr"`
	CSSWidth       int     `json:"css_width"`
	CSSHeight      int     `json:"css_height"`
	ViewportWidth  int     `json:"viewport_width"`
	ViewportHeight int     `json:"viewport_height"`
	Orientation    string  `json:"orientation"`
}

type HardwareInfo struct {
	HardwareConcurrency int    `json:"hardware_concurrency"`
	DeviceMemoryGB      int    `json:"device_memory_gb"`
	WebGLVendor         string `json:"webgl_vendor"`
	WebGLRenderer       string `json:"webgl_renderer"`
}

type TouchInfo struct {
	MaxTouchPoints int       `json:"max_touch_points"`
	OnTouchStart   bool      `json:"ontouchstart"`
	PointerEvents  bool      `json:"pointer_events"`
	CoarsePointer  bool      `json:"coarse_pointer"`
	HoverNone      bool      `json:"hover_none"`
	Gestures       []Gesture `json:"gestures"`
}

type Gesture struct {
	Name    string       `json:"name"`
	StartMS int          `json:"start_ms"`
	Frames  []TouchFrame `json:"frames"`
}

type TouchFrame struct {
	Kind     string  `json:"kind"`
	ID       int     `json:"id"`
	TMS      int     `json:"t_ms"`
	X        float64 `json:"x"`
	Y        float64 `json:"y"`
	Pressure float64 `json:"pressure,omitempty"`
	RadiusX  float64 `json:"radius_x,omitempty"`
	RadiusY  float64 `json:"radius_y,omitempty"`
}

var (
	reSamsungModel = regexp.MustCompile(`^SM-[A-Z0-9]+$`)
	reIQOOModel    = regexp.MustCompile(`^(I\d{4}|V\d{4}[A-Z])$`)
	reVivoModel    = regexp.MustCompile(`^V\d{4}[A-Z]?$`)
	reOppoModel    = regexp.MustCompile(`^CPH\d{4}$`)
	reDigits       = regexp.MustCompile(`^\d+$`)
	reVersion      = regexp.MustCompile(`^\d+(\.\d+){1,3}$`)
	rePToken       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ()+_.-]{1,40}$`)
)

// parseDeviceSets decodes and validates device-sets.json. Invalid individual
// sets are dropped with a log line; an empty or structurally broken file is an
// error so the caller can fall back to the legacy UA pool.
func parseDeviceSets(raw []byte) ([]DeviceSet, error) {
	var f DeviceSetsFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	if f.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported schema_version %d", f.SchemaVersion)
	}
	if len(f.Sets) == 0 {
		return nil, fmt.Errorf("no sets")
	}
	seen := map[string]bool{}
	out := make([]DeviceSet, 0, len(f.Sets))
	var firstErr error
	for _, s := range f.Sets {
		if err := validateDeviceSet(s, seen); err != nil {
			log.Printf("[device-sets] set %q rejected: %v", s.ID, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		seen[s.ID] = true
		b, _ := json.Marshal(s)
		sum := sha256.Sum256(b)
		s.sha = hex.EncodeToString(sum[:])
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid sets: %v", firstErr)
	}
	return out, nil
}

// validateDeviceSet enforces cross-field consistency so a hand edit cannot
// create a desktop-with-mobile-hints or Chrome-146-with-Chrome-131-TLS set.
func validateDeviceSet(s DeviceSet, seen map[string]bool) error {
	if strings.TrimSpace(s.ID) == "" {
		return fmt.Errorf("empty id")
	}
	if seen[s.ID] {
		return fmt.Errorf("duplicate id")
	}
	if strings.TrimSpace(s.Label) == "" || strings.TrimSpace(s.Vendor) == "" {
		return fmt.Errorf("empty label/vendor")
	}
	switch s.Vendor {
	case "Samsung":
		if !reSamsungModel.MatchString(s.Device.Model) {
			return fmt.Errorf("invalid Samsung model %q", s.Device.Model)
		}
	case "iQOO":
		if !reIQOOModel.MatchString(s.Device.Model) {
			return fmt.Errorf("invalid iQOO model %q", s.Device.Model)
		}
	case "vivo":
		if !reVivoModel.MatchString(s.Device.Model) {
			return fmt.Errorf("invalid vivo model %q", s.Device.Model)
		}
	case "Oppo":
		if !reOppoModel.MatchString(s.Device.Model) {
			return fmt.Errorf("invalid Oppo model %q (CPH#### expected)", s.Device.Model)
		}
	default:
		return fmt.Errorf("unsupported vendor %q", s.Vendor)
	}
	if !rePToken.MatchString(s.Device.MarketingName) {
		return fmt.Errorf("invalid marketing_name %q", s.Device.MarketingName)
	}
	if s.Device.OS != "Android" || s.Device.FormFactor != "Mobile" {
		return fmt.Errorf("device must be Android Mobile")
	}
	if !reDigits.MatchString(s.Device.OSVersion) {
		return fmt.Errorf("invalid os_version %q", s.Device.OSVersion)
	}
	if !reVersion.MatchString(s.Device.PlatformVersion) {
		return fmt.Errorf("invalid platform_version %q", s.Device.PlatformVersion)
	}
	if s.Device.RAMGB < 2 || s.Device.RAMGB > 24 {
		return fmt.Errorf("implausible ram_gb %d", s.Device.RAMGB)
	}
	if strings.TrimSpace(s.Device.SoC) == "" {
		return fmt.Errorf("empty soc")
	}

	b := s.Browser
	if b.Family != "Chrome" {
		return fmt.Errorf("browser family %q unsupported for device sets", b.Family)
	}
	if b.Major < 100 {
		return fmt.Errorf("implausible Chrome major %d", b.Major)
	}
	if !strings.HasPrefix(b.UAVersion, fmt.Sprintf("%d.", b.Major)) {
		return fmt.Errorf("ua_version %q does not match major %d", b.UAVersion, b.Major)
	}
	wantTLS := fmt.Sprintf("Chrome_%d", b.Major)
	if b.TLSProfile != wantTLS {
		return fmt.Errorf("tls_profile %q must equal %q", b.TLSProfile, wantTLS)
	}
	if _, ok := deviceTLSProfile(b.TLSProfile); !ok {
		return fmt.Errorf("unsupported tls_profile %q", b.TLSProfile)
	}
	if !strings.Contains(b.UserAgent, "Android") || !strings.Contains(b.UserAgent, "Chrome/"+b.UAVersion) ||
		!strings.Contains(b.UserAgent, "Mobile Safari/") {
		return fmt.Errorf("user_agent inconsistent with Android/mobile Chrome %s", b.UAVersion)
	}
	// Modern Chrome Android reduced UA is "Android 10; K"; model lives only in
	// the high-entropy hint / userAgentData.
	if !strings.Contains(b.UserAgent, "Android 10; K") {
		return fmt.Errorf("user_agent must use reduced Android 10; K form")
	}
	if strings.TrimSpace(b.Accept) == "" || strings.TrimSpace(b.AcceptLanguage) == "" || strings.TrimSpace(b.AcceptEncoding) == "" {
		return fmt.Errorf("empty accept headers")
	}
	if strings.Contains(strings.ToLower(b.UserAgent), "wv)") {
		return fmt.Errorf("webview UA rejected")
	}

	uad := b.UserAgentData
	if !uad.Mobile || uad.Platform != "Android" {
		return fmt.Errorf("user_agent_data must be mobile Android")
	}
	if uad.Model != s.Device.Model {
		return fmt.Errorf("user_agent_data.model %q != device.model %q", uad.Model, s.Device.Model)
	}
	if uad.PlatformVersion != s.Device.PlatformVersion {
		return fmt.Errorf("user_agent_data.platform_version mismatch")
	}
	if uad.Architecture != "arm" || uad.Bitness != "64" {
		return fmt.Errorf("expected arm64 architecture")
	}
	if len(uad.FormFactors) == 0 || uad.FormFactors[0] != "Mobile" {
		return fmt.Errorf("form_factors must start with Mobile")
	}
	foundMajor := false
	for _, br := range uad.Brands {
		if strings.TrimSpace(br.Brand) == "" || strings.TrimSpace(br.Version) == "" {
			return fmt.Errorf("blank brand entry")
		}
		if br.Brand == "Google Chrome" && br.Version == fmt.Sprintf("%d", b.Major) {
			foundMajor = true
		}
	}
	if !foundMajor {
		return fmt.Errorf("user_agent_data.brands missing Google Chrome %d", b.Major)
	}

	le := b.ClientHints.LowEntropy
	if le["sec-ch-ua-mobile"] != "?1" {
		return fmt.Errorf("sec-ch-ua-mobile must be ?1 for mobile")
	}
	if le["sec-ch-ua-platform"] != `"Android"` {
		return fmt.Errorf("sec-ch-ua-platform must be Android")
	}
	if !strings.Contains(le["sec-ch-ua"], fmt.Sprintf(`"%d"`, b.Major)) {
		return fmt.Errorf("sec-ch-ua missing major %d", b.Major)
	}

	loc := s.Locale
	if !strings.HasPrefix(b.AcceptLanguage, loc.Language) {
		return fmt.Errorf("accept_language inconsistent with locale.language")
	}
	if len(loc.Languages) == 0 || loc.Languages[0] != loc.Language {
		return fmt.Errorf("locale.languages must start with locale.language")
	}
	if _, err := time.LoadLocation(loc.Timezone); err != nil {
		return fmt.Errorf("invalid timezone %q: %v", loc.Timezone, err)
	}

	sc := s.Screen
	if sc.DPR < 1 || sc.DPR > 5 || sc.CSSWidth <= 0 || sc.CSSHeight <= 0 ||
		sc.ViewportWidth <= 0 || sc.ViewportHeight <= 0 {
		return fmt.Errorf("implausible screen metrics")
	}
	if sc.ViewportWidth > sc.CSSWidth || sc.ViewportHeight > sc.CSSHeight {
		return fmt.Errorf("viewport larger than CSS screen")
	}
	if sc.CSSHeight < sc.CSSWidth {
		return fmt.Errorf("expected portrait screen")
	}
	if want := float64(sc.CSSWidth) * sc.DPR; sc.PhysicalWidth <= 0 || sc.PhysicalWidth < int(want*0.95) || sc.PhysicalWidth > int(want*1.05)+1 {
		return fmt.Errorf("physical_width %d inconsistent with css_width %d * dpr %.2f", sc.PhysicalWidth, sc.CSSWidth, sc.DPR)
	}
	if want := float64(sc.CSSHeight) * sc.DPR; sc.PhysicalHeight <= 0 || sc.PhysicalHeight < int(want*0.95) || sc.PhysicalHeight > int(want*1.05)+1 {
		return fmt.Errorf("physical_height %d inconsistent with css_height %d * dpr %.2f", sc.PhysicalHeight, sc.CSSHeight, sc.DPR)
	}
	if sc.Orientation != "portrait-primary" {
		return fmt.Errorf("orientation must be portrait-primary")
	}

	hw := s.Hardware
	if hw.HardwareConcurrency < 2 || hw.HardwareConcurrency > 16 {
		return fmt.Errorf("implausible hardware_concurrency %d", hw.HardwareConcurrency)
	}
	if hw.DeviceMemoryGB < 2 || hw.DeviceMemoryGB > 24 {
		return fmt.Errorf("implausible device_memory_gb %d", hw.DeviceMemoryGB)
	}
	if hw.DeviceMemoryGB > s.Device.RAMGB {
		return fmt.Errorf("device_memory_gb exceeds ram_gb")
	}
	lowGPU := strings.ToLower(hw.WebGLRenderer)
	if strings.Contains(lowGPU, "nvidia") || strings.Contains(lowGPU, "intel") ||
		strings.Contains(lowGPU, "apple") || strings.Contains(lowGPU, "direct3d") {
		return fmt.Errorf("desktop GPU renderer rejected: %q", hw.WebGLRenderer)
	}
	switch hw.WebGLVendor {
	case "Qualcomm":
		if !strings.Contains(lowGPU, "adreno") {
			return fmt.Errorf("Qualcomm vendor needs Adreno renderer")
		}
	case "ARM":
		if !strings.Contains(lowGPU, "mali") && !strings.Contains(lowGPU, "immortalis") {
			return fmt.Errorf("ARM vendor needs Mali/Immortalis renderer")
		}
	default:
		return fmt.Errorf("unsupported webgl_vendor %q", hw.WebGLVendor)
	}
	if len(s.Fonts) == 0 {
		return fmt.Errorf("empty fonts")
	}
	for _, f := range s.Fonts {
		if strings.TrimSpace(f) == "" || len(f) > 40 {
			return fmt.Errorf("invalid font %q", f)
		}
	}

	t := s.Touch
	if t.MaxTouchPoints < 1 || t.MaxTouchPoints > 10 {
		return fmt.Errorf("implausible max_touch_points %d", t.MaxTouchPoints)
	}
	if !t.OnTouchStart || !t.PointerEvents || !t.CoarsePointer || !t.HoverNone {
		return fmt.Errorf("touch capability flags must be true for mobile")
	}
	if len(t.Gestures) == 0 {
		return fmt.Errorf("missing touch gestures")
	}
	names := map[string]bool{}
	for _, g := range t.Gestures {
		if strings.TrimSpace(g.Name) == "" || names[g.Name] {
			return fmt.Errorf("blank or duplicate gesture name %q", g.Name)
		}
		names[g.Name] = true
		if g.StartMS < 0 || len(g.Frames) < 2 {
			return fmt.Errorf("gesture %q needs >=2 frames and non-negative start", g.Name)
		}
		if g.Frames[0].Kind != "pointerdown" || g.Frames[len(g.Frames)-1].Kind != "pointerup" {
			return fmt.Errorf("gesture %q must start pointerdown and end pointerup", g.Name)
		}
		lastT := -1
		id := g.Frames[0].ID
		for _, fr := range g.Frames {
			switch fr.Kind {
			case "pointerdown", "pointermove", "pointerup":
			default:
				return fmt.Errorf("gesture %q unknown frame kind %q", g.Name, fr.Kind)
			}
			if fr.ID != id {
				return fmt.Errorf("gesture %q pointer id changed", g.Name)
			}
			if fr.TMS < lastT {
				return fmt.Errorf("gesture %q timestamps not monotonic", g.Name)
			}
			lastT = fr.TMS
			if fr.X < 0 || fr.X > float64(sc.ViewportWidth) || fr.Y < 0 || fr.Y > float64(sc.ViewportHeight) {
				return fmt.Errorf("gesture %q point (%v,%v) outside viewport", g.Name, fr.X, fr.Y)
			}
			if fr.Pressure < 0 || fr.Pressure > 1 {
				return fmt.Errorf("gesture %q pressure out of range", g.Name)
			}
			if fr.RadiusX < 0 || fr.RadiusY < 0 {
				return fmt.Errorf("gesture %q negative radius", g.Name)
			}
		}
	}
	return nil
}

// deviceTLSProfile resolves an allowlisted TLS profile name. Only exact
// profiles are accepted (no "nearest older major" guessing for sets).
func deviceTLSProfile(name string) (profiles.ClientProfile, bool) {
	switch name {
	case "Chrome_152":
		return profiles.Chrome_152, true
	case "Chrome_150":
		return profiles.Chrome_150, true
	case "Chrome_146":
		return profiles.Chrome_146, true
	case "Chrome_144":
		return profiles.Chrome_144, true
	case "Chrome_133":
		return profiles.Chrome_133, true
	case "Chrome_131":
		return profiles.Chrome_131, true
	case "Chrome_124":
		return profiles.Chrome_124, true
	case "Chrome_120":
		return profiles.Chrome_120, true
	}
	return profiles.ClientProfile{}, false
}

// UAProfile compiles the set into the wire profile used by the checkout flow.
// Only low-entropy hints are part of the default wire profile; high-entropy
// hints are attached by applyUA only when SHOPMOD_SEND_HIGH_ENTROPY_HINTS=true.
func (d DeviceSet) UAProfile() UAProfile {
	tlsP, _ := deviceTLSProfile(d.Browser.TLSProfile)
	le := d.Browser.ClientHints.LowEntropy
	return UAProfile{
		UA:                d.Browser.UserAgent,
		Accept:            d.Browser.Accept,
		ChUA:              le["sec-ch-ua"],
		ChMobile:          le["sec-ch-ua-mobile"],
		ChPlatform:        le["sec-ch-ua-platform"],
		AcceptLanguage:    d.Browser.AcceptLanguage,
		ChModel:           `"` + d.Device.Model + `"`,
		ChPlatformVersion: `"` + d.Device.PlatformVersion + `"`,
		TLS:               tlsP,
		SetID:             d.ID,
	}
}

// ---------------------------------------------------------------------------
// Process store: random initial set, fixed TTL, shuffled-bag rotation
// ---------------------------------------------------------------------------

type deviceSetStore struct {
	mu         sync.Mutex
	sets       []DeviceSet
	ttl        time.Duration
	now        func() time.Time
	pick       func(n int) int
	order      []int // remaining indices in the current shuffled cycle
	cur        int
	expires    time.Time
	epoch      int64
	started    time.Time
	instanceID string
	source     string
}

func defaultDevicePick(n int) int {
	if n <= 1 {
		return 0
	}
	return rand.IntN(n)
}

func newInstanceID() string {
	b := make([]byte, 8)
	if _, err := crand.Read(b); err != nil {
		return fmt.Sprintf("pid-%d-%d", os.Getpid(), time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// newDeviceSetStore pins a random first set immediately. ttl <= 0 keeps that
// set for the process lifetime. pick/now are injectable for tests.
func newDeviceSetStore(sets []DeviceSet, ttl time.Duration, now func() time.Time, pick func(n int) int, instanceID, source string) *deviceSetStore {
	if now == nil {
		now = time.Now
	}
	if pick == nil {
		pick = defaultDevicePick
	}
	s := &deviceSetStore{
		sets:       sets,
		ttl:        ttl,
		now:        now,
		pick:       pick,
		cur:        -1,
		started:    now(),
		instanceID: instanceID,
		source:     source,
	}
	order := s.shuffleIndices()
	if len(order) > 0 {
		s.cur = order[0]
		s.order = order[1:]
		if s.ttl > 0 {
			s.expires = s.started.Add(s.ttl)
		}
	}
	return s
}

// shuffleIndices returns a Fisher-Yates permutation of 0..len(sets)-1.
func (s *deviceSetStore) shuffleIndices() []int {
	n := len(s.sets)
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j := s.pick(i + 1)
		if j < 0 || j > i {
			j = i
		}
		idx[i], idx[j] = idx[j], idx[i]
	}
	return idx
}

// advanceLocked moves to the next set in the shuffled bag, reshuffling when the
// cycle is exhausted and never repeating the current set immediately.
func (s *deviceSetStore) advanceLocked(now time.Time) {
	if len(s.sets) <= 1 {
		return
	}
	if len(s.order) == 0 {
		order := s.shuffleIndices()
		if len(order) > 1 && order[0] == s.cur {
			order[0], order[1] = order[1], order[0]
		}
		s.order = order
	}
	next := s.order[0]
	s.order = s.order[1:]
	if next == s.cur { // defensive: pick next available if bag oddity
		if len(s.order) > 0 {
			next, s.order[0] = s.order[0], next
		}
	}
	s.cur = next
	s.epoch++
	if s.ttl > 0 {
		s.expires = now.Add(s.ttl)
	}
	log.Printf("[device-sets] rotated to %s (%s %s) epoch=%d", s.sets[s.cur].ID, s.sets[s.cur].Vendor, s.sets[s.cur].Device.Model, s.epoch)
}

// Current returns the set pinned for this process, rotating lazily when the
// fixed TTL has elapsed. Safe for concurrent cards; call once per card and pass
// the snapshot down so one card never switches identity mid-flight.
func (s *deviceSetStore) Current() DeviceSet {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sets) == 0 {
		return DeviceSet{}
	}
	if s.cur < 0 {
		order := s.shuffleIndices()
		s.cur = order[0]
		s.order = order[1:]
		s.expires = s.now().Add(s.ttl)
	}
	now := s.now()
	if s.ttl > 0 && len(s.sets) > 1 && !now.Before(s.expires) {
		s.advanceLocked(now)
	}
	return s.sets[s.cur]
}

// RotateNow forces the next set in the shuffled bag immediately (used after a
// bot/challenge block so the next card does not reuse a flagged fingerprint).
func (s *deviceSetStore) RotateNow() DeviceSet {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sets) == 0 {
		return DeviceSet{}
	}
	if s.cur < 0 {
		order := s.shuffleIndices()
		s.cur = order[0]
		s.order = order[1:]
		if s.ttl > 0 {
			s.expires = s.now().Add(s.ttl)
		}
		return s.sets[s.cur]
	}
	if len(s.sets) > 1 {
		s.advanceLocked(s.now())
	}
	return s.sets[s.cur]
}

// rotateOnBlockAdaptive rotates the process set after a bot/challenge signal.
// The old per-card random UA pool avoided reusing one fingerprint for every
// request; a process-pinned set must at least rotate when the store flags it.
func rotateOnBlock(res CheckResult) {
	if deviceSets == nil || !cfg.RotateOnBlock {
		return
	}
	sig := strings.ToUpper(res.Response + " " + res.Code)
	for _, marker := range []string{
		"CAPTCHA", "CHECKPOINT", "SITE REQUIRES LOGIN",
		"FAILED TO GET SESSION TOKEN", "HTTP 429", "HTTP 401",
	} {
		if strings.Contains(sig, marker) {
			deviceSets.RotateNow()
			return
		}
	}
}

type deviceSetStatus struct {
	Set            DeviceSet
	Epoch          int64
	Expires        time.Time
	NextRotationIn time.Duration
	Pending        bool
}

// Status reports the active set WITHOUT advancing rotation (read-only), so
// polling /debug/device never changes which identity is in use.
func (s *deviceSetStore) Status() deviceSetStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sets) == 0 || s.cur < 0 {
		return deviceSetStatus{}
	}
	st := deviceSetStatus{Set: s.sets[s.cur], Epoch: s.epoch, Expires: s.expires}
	if s.ttl > 0 {
		now := s.now()
		if now.Before(s.expires) {
			st.NextRotationIn = s.expires.Sub(now)
		} else {
			st.Pending = true
		}
	}
	return st
}

// allSets returns a copy of the sets slice (debug/tests).
func (s *deviceSetStore) allSets() []DeviceSet {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]DeviceSet, len(s.sets))
	copy(out, s.sets)
	return out
}

// initDeviceSets loads the embedded sets (or SHOPMOD_SETS_PATH) and pins the
// process identity. Returns nil on total failure so the legacy UA pool remains
// as a safe fallback.
func initDeviceSets() *deviceSetStore {
	raw := deviceSetsJSON
	source := "embedded"
	if path := strings.TrimSpace(os.Getenv("SHOPMOD_SETS_PATH")); path != "" {
		if b, err := os.ReadFile(path); err != nil {
			log.Printf("[device-sets] SHOPMOD_SETS_PATH=%s: %v (using embedded sets)", path, err)
		} else {
			raw = b
			source = path
		}
	}
	sets, err := parseDeviceSets(raw)
	if err != nil {
		log.Printf("[device-sets] falling back to legacy UA pool: %v", err)
		return nil
	}
	ttl := time.Duration(cfg.SetsTTLSeconds) * time.Second
	store := newDeviceSetStore(sets, ttl, nil, nil, newInstanceID(), source)
	cur := store.Status()
	log.Printf("[device-sets] loaded %d sets from %s; pinned %s (%s %s), ttl=%s",
		len(sets), source, cur.Set.ID, cur.Set.Vendor, cur.Set.Device.Model, ttl)
	return store
}

var deviceSets *deviceSetStore

func init() {
	deviceSets = initDeviceSets()
}

// CurrentDeviceSet returns the set pinned for this process, or false when
// device sets are unavailable (legacy UA pool mode).
func CurrentDeviceSet() (DeviceSet, bool) {
	if deviceSets == nil {
		return DeviceSet{}, false
	}
	d := deviceSets.Current()
	return d, true
}

// handleDebugDevice exposes process identity and active-set state. Disabled
// (404) unless SHOPMOD_DEBUG_TOKEN is set; callers must send X-Debug-Token.
func handleDebugDevice(w http.ResponseWriter, r *http.Request) {
	if deviceSets == nil || cfg.DebugToken == "" {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	tok := r.Header.Get("X-Debug-Token")
	if tok == "" {
		tok = r.URL.Query().Get("token")
	}
	if subtle.ConstantTimeCompare([]byte(tok), []byte(cfg.DebugToken)) != 1 {
		jsonResp(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if r.URL.Query().Get("rotate") == "1" {
		// Explicit verification action only: triggers the same lazy rotation a
		// card request would perform. Plain polling never rotates.
		deviceSets.Current()
	}
	st := deviceSets.Status()
	now := time.Now()
	nextSec := int(st.NextRotationIn.Seconds())
	result := map[string]interface{}{
		"status":               "ok",
		"instance_id":          deviceSets.instanceID,
		"process_started_at":   deviceSets.started.UTC().Format(time.RFC3339),
		"uptime_sec":           int64(now.Sub(deviceSets.started).Seconds()),
		"set_id":               st.Set.ID,
		"set_label":            st.Set.Label,
		"vendor":               st.Set.Vendor,
		"model":                st.Set.Device.Model,
		"browser_major":        st.Set.Browser.Major,
		"tls_profile":          st.Set.Browser.TLSProfile,
		"set_sha256":           st.Set.sha,
		"rotation_seconds":     int(deviceSets.ttl / time.Second),
		"rotation_epoch":       st.Epoch,
		"next_rotation_in_sec": nextSec,
		"pending_rotation":     st.Pending,
		"sets_count":           len(deviceSets.sets),
		"sets_source":          deviceSets.source,
	}
	if cfg.DebugFull {
		result["set"] = st.Set
	}
	jsonResp(w, http.StatusOK, result)
}
