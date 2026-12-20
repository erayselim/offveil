package splittunnel

import (
	"context"
	"errors"
	"log/slog"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultTrackerPollInterval = time.Second
	defaultTrackerDebounce     = 250 * time.Millisecond
)

// ProcessInfo is one entry in an OS process table snapshot.
type ProcessInfo struct {
	PID  uint32
	PPID uint32
	Path string
}

// ProcessScanner returns a point-in-time snapshot of running processes.
type ProcessScanner func(ctx context.Context) ([]ProcessInfo, error)

// TrackerOptions configures a dynamic child-process tracker.
type TrackerOptions struct {
	RuleSetPath  string
	Config       Config
	PollInterval time.Duration
	Debounce     time.Duration
	Scanner      ProcessScanner
	Confirm      func(context.Context) error
	// OnChange runs in write order after confirmation. It must not re-enter the tracker.
	OnChange func(cfg Config, dynamicPaths []string)

	// platform overrides hostPlatform in cross-platform unit tests.
	platform *targetPlatform
	// bundleLookup overrides macOS bundle ID / sibling discovery in tests.
	bundleLookup *darwinBundleLookup
}

type trackedPID struct {
	ppid uint32
	key  string
}

// Tracker watches for out-of-tree child processes spawned by selected
// applications and updates the local sing-box rule-set file with debounce.
type Tracker struct {
	ruleSetPath  string
	pollInterval time.Duration
	debounce     time.Duration
	scanner      ProcessScanner
	confirm      func(context.Context) error
	onChange     func(cfg Config, dynamicPaths []string)
	plat         targetPlatform
	bundleLookup darwinBundleLookup

	writeMu sync.Mutex

	mu                sync.Mutex
	cfg               Config
	configGen         uint64
	staticRegexes     []*regexp.Regexp
	configBundleIDs   map[string]struct{}
	bundleIDCache     map[string]string
	trackedPIDs       map[uint32]trackedPID
	dynamicPaths      []string
	lastWritten       []string
	lastSnapshot      []ProcessInfo
	lastSnapshotValid bool

	cancel context.CancelFunc
	done   chan struct{}
}

// NewTracker constructs a Tracker for opts. Call Start to begin polling.
func NewTracker(opts TrackerOptions) (*Tracker, error) {
	plat := hostPlatform
	if opts.platform != nil {
		plat = *opts.platform
	}
	var lookup darwinBundleLookup
	if opts.bundleLookup != nil {
		lookup = *opts.bundleLookup
	} else if plat == platformDarwin {
		lookup = defaultDarwinBundleLookup()
	}
	norm, err := normalizeForPlatform(opts.Config, plat)
	if err != nil {
		return nil, err
	}
	staticRes, err := compileStaticRegexes(norm, plat, lookup)
	if err != nil {
		return nil, err
	}
	var bundleIDs map[string]struct{}
	if plat == platformDarwin {
		bundleIDs = configuredBundleIDs(norm.Apps, lookup.readID)
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = defaultTrackerPollInterval
	}
	debounce := opts.Debounce
	if debounce < 0 {
		debounce = 0
	}
	scanner := opts.Scanner
	if scanner == nil {
		scanner = newPlatformScanner()
	}
	return &Tracker{
		ruleSetPath:     opts.RuleSetPath,
		pollInterval:    poll,
		debounce:        debounce,
		scanner:         scanner,
		confirm:         opts.Confirm,
		onChange:        opts.OnChange,
		plat:            plat,
		bundleLookup:    lookup,
		cfg:             norm,
		staticRegexes:   staticRes,
		configBundleIDs: bundleIDs,
		bundleIDCache:   make(map[string]string),
		trackedPIDs:     make(map[uint32]trackedPID),
	}, nil
}

// Start runs the background polling loop until ctx is canceled or Stop is called.
func (t *Tracker) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	t.mu.Lock()
	if t.cancel != nil {
		t.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	t.cancel = cancel
	t.done = done
	t.mu.Unlock()

	go t.loop(runCtx, done)
}

// Stop cancels the background loop and waits for it to exit.
func (t *Tracker) Stop() {
	t.mu.Lock()
	cancel := t.cancel
	done := t.done
	t.cancel = nil
	t.done = nil
	t.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// DynamicPaths returns a copy of currently tracked out-of-tree child paths.
func (t *Tracker) DynamicPaths() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.dynamicPaths...)
}

// UpdateConfig replaces the tracked application config, immediately rescans
// running processes, writes the rule-set file once if configured, and returns
// the resulting out-of-tree dynamic paths.
func (t *Tracker) UpdateConfig(ctx context.Context, cfg Config) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	norm, err := normalizeForPlatform(cfg, t.plat)
	if err != nil {
		return nil, err
	}
	staticRes, err := compileStaticRegexes(norm, t.plat, t.bundleLookup)
	if err != nil {
		return nil, err
	}
	var bundleIDs map[string]struct{}
	if t.plat == platformDarwin {
		bundleIDs = configuredBundleIDs(norm.Apps, t.bundleLookup.readID)
	}

	var procs []ProcessInfo
	if norm.Mode != ModeAll && len(norm.Apps) > 0 && t.scanner != nil {
		snap, scanErr := t.scanner(ctx)
		if scanErr != nil {
			return nil, scanErr
		}
		procs = snap
	}

	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	t.mu.Lock()
	oldCfg, oldPaths := t.cfg, t.lastWritten
	t.mu.Unlock()
	// Evaluate on a temporary snapshot so a failed update cannot change
	// the running tracker or suppress the next retry.
	next := &Tracker{cfg: norm, staticRegexes: staticRes, configBundleIDs: bundleIDs, bundleIDCache: make(map[string]string), plat: t.plat, bundleLookup: t.bundleLookup}
	dyn := next.evaluateSnapshotLocked(procs)
	if err := t.writeRuleSet(ctx, norm, dyn); err != nil {
		return nil, errors.Join(err, t.writeRuleSet(ctx, oldCfg, oldPaths))
	}
	t.mu.Lock()
	t.cfg = norm
	t.configGen++
	t.staticRegexes = staticRes
	t.configBundleIDs = bundleIDs
	t.bundleIDCache = next.bundleIDCache
	t.trackedPIDs = next.trackedPIDs
	t.lastSnapshot = append([]ProcessInfo(nil), procs...)
	t.lastSnapshotValid = len(procs) > 0
	t.dynamicPaths = dyn
	t.lastWritten = append([]string(nil), dyn...)
	t.mu.Unlock()

	// Keep confirmation and connection reconciliation in file-write order.
	if t.onChange != nil {
		t.onChange(norm.Clone(), append([]string(nil), dyn...))
	}
	return append([]string(nil), dyn...), nil
}

// ScanOnce runs one process-table scan and returns the current dynamic paths
// and whether they changed since the last written state.
func (t *Tracker) ScanOnce(ctx context.Context) ([]string, bool, error) {
	dyn, changed, _, err := t.scanOnceWithGen(ctx)
	return dyn, changed, err
}

func (t *Tracker) scanOnceWithGen(ctx context.Context) ([]string, bool, uint64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	t.mu.Lock()
	active := t.cfg.Mode != ModeAll && len(t.cfg.Apps) > 0
	gen := t.configGen
	t.mu.Unlock()

	if !active || t.scanner == nil {
		t.mu.Lock()
		if t.configGen != gen {
			dyn := append([]string(nil), t.dynamicPaths...)
			curGen := t.configGen
			t.mu.Unlock()
			return dyn, false, curGen, nil
		}
		changed := len(t.lastWritten) != 0
		t.trackedPIDs = make(map[uint32]trackedPID)
		t.dynamicPaths = nil
		t.lastSnapshot = nil
		t.lastSnapshotValid = false
		t.mu.Unlock()
		return nil, changed, gen, nil
	}

	procs, err := t.scanner(ctx)
	if err != nil {
		return nil, false, gen, err
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.configGen != gen {
		return append([]string(nil), t.dynamicPaths...), false, t.configGen, nil
	}
	// Fast path: when the OS process snapshot is identical to the previous tick
	// and config has not changed, dynamicPaths cannot change.
	if t.lastSnapshotValid && slices.Equal(procs, t.lastSnapshot) {
		changed := !slices.Equal(t.dynamicPaths, t.lastWritten)
		return append([]string(nil), t.dynamicPaths...), changed, gen, nil
	}
	t.lastSnapshot = append(t.lastSnapshot[:0], procs...)
	t.lastSnapshotValid = true
	dyn := t.evaluateSnapshotLocked(procs)
	t.dynamicPaths = dyn
	changed := !slices.Equal(dyn, t.lastWritten)
	return append([]string(nil), dyn...), changed, gen, nil
}

func (t *Tracker) loop(ctx context.Context, done chan struct{}) {
	defer close(done)

	ticker := time.NewTicker(t.pollInterval)
	defer ticker.Stop()

	var (
		debounceTimer *time.Timer
		debounceCh    <-chan time.Time
		pendingPaths  []string
		pendingGen    uint64
		hasPending    bool
	)
	stopDebounce := func() {
		if debounceTimer != nil {
			if !debounceTimer.Stop() {
				select {
				case <-debounceTimer.C:
				default:
				}
			}
			debounceTimer = nil
		}
		debounceCh = nil
		hasPending = false
		pendingPaths = nil
		pendingGen = 0
	}
	defer stopDebounce()

	flush := func(paths []string, gen uint64) {
		t.writeMu.Lock()
		defer t.writeMu.Unlock()
		t.mu.Lock()
		if t.configGen != gen || slices.Equal(paths, t.lastWritten) {
			t.mu.Unlock()
			return
		}
		cfg := t.cfg.Clone()
		t.mu.Unlock()
		if err := t.writeRuleSet(ctx, cfg, paths); err != nil {
			if ctx.Err() == nil {
				err = errors.Join(err, t.writeRuleSet(ctx, cfg, t.lastWrittenCopy()))
			}
			slog.Warn("splittunnel tracker: apply ruleset", "err", err)
			return
		}
		t.mu.Lock()
		t.lastWritten = append([]string(nil), paths...)
		t.mu.Unlock()
		if t.onChange != nil {
			t.onChange(cfg, append([]string(nil), paths...))
		}
	}

	poll := func() {
		dyn, changed, gen, err := t.scanOnceWithGen(ctx)
		if err != nil {
			if ctx.Err() == nil {
				slog.Debug("splittunnel tracker: scan", "err", err)
			}
			return
		}
		if !changed {
			if hasPending && (gen != pendingGen || slices.Equal(dyn, t.lastWrittenCopy())) {
				stopDebounce()
			}
			return
		}
		if t.debounce == 0 {
			flush(dyn, gen)
			return
		}
		if hasPending && gen == pendingGen && slices.Equal(dyn, pendingPaths) {
			return
		}
		pendingPaths = dyn
		pendingGen = gen
		hasPending = true
		if debounceTimer == nil {
			debounceTimer = time.NewTimer(t.debounce)
			debounceCh = debounceTimer.C
		} else {
			if !debounceTimer.Stop() {
				select {
				case <-debounceTimer.C:
				default:
				}
			}
			debounceTimer.Reset(t.debounce)
		}
	}

	// Perform an initial scan shortly after start so already-running out-of-tree
	// children are discovered without waiting a full poll interval.
	poll()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			poll()
		case <-debounceCh:
			paths, gen := pendingPaths, pendingGen
			stopDebounce()
			flush(paths, gen)
		}
	}
}

func (t *Tracker) lastWrittenCopy() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.lastWritten...)
}

func (t *Tracker) writeRuleSet(ctx context.Context, cfg Config, dynamicPaths []string) error {
	if t.ruleSetPath == "" {
		return nil
	}
	data, err := compileRuleSetWithLookup(cfg, dynamicPaths, t.plat, t.bundleLookup)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(t.ruleSetPath, data, 0o644); err != nil {
		return err
	}
	if t.confirm != nil {
		return t.confirm(ctx)
	}
	return nil
}

func (t *Tracker) evaluateSnapshotLocked(procs []ProcessInfo) []string {
	if t.cfg.Mode == ModeAll || len(t.cfg.Apps) == 0 || len(procs) == 0 {
		t.trackedPIDs = make(map[uint32]trackedPID)
		return nil
	}

	type cleanProc struct {
		pid  uint32
		ppid uint32
		path string
		key  string
	}

	byPID := make(map[uint32]cleanProc, len(procs))
	children := make(map[uint32][]uint32, len(procs))
	for _, p := range procs {
		if p.PID == 0 {
			continue
		}
		cp := cleanProc{pid: p.PID, ppid: p.PPID}
		if strings.TrimSpace(p.Path) != "" {
			if cleaned, err := cleanPathForPlatform(p.Path, t.plat); err == nil {
				cp.path = cleaned
				cp.key = canonicalKeyForPlatform(cleaned, t.plat)
			}
		}
		byPID[p.PID] = cp
		if p.PPID != 0 && p.PPID != p.PID {
			children[p.PPID] = append(children[p.PPID], p.PID)
		}
	}

	visited := make(map[uint32]bool)
	queue := make([]uint32, 0, 16)
	nextTracked := make(map[uint32]trackedPID)
	dynamicByKey := make(map[string]string)

	// Seed BFS with processes matching static app regexes or (on macOS) sibling
	// .app bundles sharing a configured app's CFBundleIdentifier (handles thin
	// launcher stubs that spawn versioned runtime bundles via LaunchServices).
	var adoptedBundleRes []*regexp.Regexp
	for pid, cp := range byPID {
		if cp.path == "" {
			continue
		}
		if matchesAny(t.staticRegexes, cp.path) {
			visited[pid] = true
			queue = append(queue, pid)
			continue
		}
		if t.plat == platformDarwin && len(t.configBundleIDs) > 0 && !isSystemOrShellProcess(cp.path, t.plat) {
			if bundleRoot, ok := isDarwinBundleRootMatch(cp.path); ok {
				if id := t.cachedBundleIDLocked(bundleRoot); id != "" {
					if _, match := t.configBundleIDs[id]; match {
						visited[pid] = true
						queue = append(queue, pid)
						scope := resolveDarwinScope(bundleRoot)
						if re, err := regexp.Compile(scope.Regex); err == nil {
							adoptedBundleRes = append(adoptedBundleRes, re)
						}
						bundleKey := canonicalKeyForPlatform(bundleRoot, t.plat)
						if _, exists := dynamicByKey[bundleKey]; !exists {
							dynamicByKey[bundleKey] = bundleRoot
						}
					}
				}
			}
		}
	}

	// Retain surviving tracked out-of-tree descendants even if their parent
	// launcher exited, guarding against PID reuse via PPID and canonical path.
	for pid, prev := range t.trackedPIDs {
		cp, alive := byPID[pid]
		if !alive || cp.path == "" || cp.ppid != prev.ppid || cp.key != prev.key {
			continue
		}
		if isSystemOrShellProcess(cp.path, t.plat) {
			continue
		}
		if !visited[pid] {
			visited[pid] = true
			queue = append(queue, pid)
		}
		if !matchesAny(t.staticRegexes, cp.path) {
			nextTracked[pid] = prev
			if _, exists := dynamicByKey[cp.key]; !exists {
				dynamicByKey[cp.key] = cp.path
			}
		}
	}

	for head := 0; head < len(queue); head++ {
		parentPID := queue[head]
		for _, childPID := range children[parentPID] {
			if visited[childPID] {
				continue
			}
			cp, ok := byPID[childPID]
			if !ok || cp.path == "" {
				continue
			}
			if isSystemOrShellProcess(cp.path, t.plat) {
				// Never adopt or traverse through shared OS shells/brokers.
				continue
			}
			visited[childPID] = true
			queue = append(queue, childPID)
			if matchesAny(t.staticRegexes, cp.path) || matchesAny(adoptedBundleRes, cp.path) {
				continue
			}
			nextTracked[childPID] = trackedPID{ppid: cp.ppid, key: cp.key}
			if _, exists := dynamicByKey[cp.key]; !exists {
				dynamicByKey[cp.key] = cp.path
			}
		}
	}

	t.trackedPIDs = nextTracked
	if len(dynamicByKey) == 0 {
		return nil
	}
	keys := make([]string, 0, len(dynamicByKey))
	for k := range dynamicByKey {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, dynamicByKey[k])
	}
	return out
}

func (t *Tracker) cachedBundleIDLocked(bundleRoot string) string {
	if id, ok := t.bundleIDCache[bundleRoot]; ok {
		return id
	}
	var id string
	if t.bundleLookup.readID != nil {
		id = sanitizeBundleID(t.bundleLookup.readID(bundleRoot))
	}
	t.bundleIDCache[bundleRoot] = id
	return id
}

func compileStaticRegexes(cfg Config, plat targetPlatform, lookup darwinBundleLookup) ([]*regexp.Regexp, error) {
	if cfg.Mode == ModeAll || len(cfg.Apps) == 0 {
		return nil, nil
	}
	_, compiled, err := buildCompiledPatterns(cfg, nil, plat, lookup)
	if err != nil {
		return nil, err
	}
	return compiled, nil
}

var windowsSystemShellBlacklist = map[string]struct{}{
	"svchost.exe":            {},
	"conhost.exe":            {},
	"explorer.exe":           {},
	"cmd.exe":                {},
	"powershell.exe":         {},
	"pwsh.exe":               {},
	"rundll32.exe":           {},
	"msiexec.exe":            {},
	"dllhost.exe":            {},
	"taskhostw.exe":          {},
	"sihost.exe":             {},
	"csrss.exe":              {},
	"services.exe":           {},
	"lsass.exe":              {},
	"wininit.exe":            {},
	"winlogon.exe":           {},
	"smss.exe":               {},
	"werfault.exe":           {},
	"wermgr.exe":             {},
	"backgroundtaskhost.exe": {},
	"runtimebroker.exe":      {},
	"searchhost.exe":         {},
	"smartscreen.exe":        {},
	"consent.exe":            {},
	"openwith.exe":           {},
	"wscript.exe":            {},
	"cscript.exe":            {},
	"mshta.exe":              {},
	"regsvr32.exe":           {},
	"schtasks.exe":           {},
	"sc.exe":                 {},
	"net.exe":                {},
	"netsh.exe":              {},
	"offveil.exe":            {},
	"offveil-core.exe":       {},
	"sing-box.exe":           {},
	"ciadpi.exe":             {},
}

var posixSystemShellBlacklist = map[string]struct{}{
	"launchd":         {},
	"sh":              {},
	"bash":            {},
	"zsh":             {},
	"dash":            {},
	"csh":             {},
	"tcsh":            {},
	"fish":            {},
	"ksh":             {},
	"osascript":       {},
	"open":            {},
	"sudo":            {},
	"su":              {},
	"login":           {},
	"xpcproxy":        {},
	"cfprefsd":        {},
	"lsd":             {},
	"mdworker":        {},
	"mdworker_shared": {},
	"syslogd":         {},
	"notifyd":         {},
	"launchctl":       {},
	"installer":       {},
	"pkgutil":         {},
	"offveil":         {},
	"offveil-core":    {},
	"sing-box":        {},
	"ciadpi":          {},
}

func isSystemOrShellProcess(cleanedPath string, plat targetPlatform) bool {
	switch plat {
	case platformWindows:
		base := strings.ToLower(winBase(cleanedPath))
		_, blocked := windowsSystemShellBlacklist[base]
		return blocked
	default:
		base := path.Base(cleanedPath)
		_, blocked := posixSystemShellBlacklist[base]
		return blocked
	}
}
