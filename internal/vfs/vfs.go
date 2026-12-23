package vfs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-git/go-billy/v5"
	"github.com/pandacooming/mcpvfs/internal/guard"
	"github.com/pandacooming/mcpvfs/internal/mcpclient"
	"github.com/pandacooming/mcpvfs/internal/policy"
	"github.com/pandacooming/mcpvfs/internal/rpc"
	"github.com/pandacooming/mcpvfs/internal/script"
)

const (
	resourceCacheTTL  = 30 * time.Second
	maxCacheEntries   = 256
	maxCacheBytes     = 64 * 1024 * 1024
	maxErrorMsgLength = 2048
)

var errResourceTooLarge = errors.New("resource exceeds max-resource-bytes")

type nodeKind int

const (
	kindDir nodeKind = iota
	kindStaticFile
	kindResource
)

type node struct {
	ino      uint64
	name     string
	kind     nodeKind
	mode     os.FileMode
	modTime  time.Time
	data     []byte // for kindStaticFile
	children map[string]*node

	// For kindResource:
	serverName string
	uri        string
	hintSize   int64
}

type cachedResource struct {
	data          []byte // already redacted when guard.RedactEnabled()
	redactedCount int
	expiresAt     time.Time
	modTime       time.Time
}

type inflightRead struct {
	done          chan struct{}
	data          []byte
	redactedCount int
	modTime       time.Time
	err           error
}

type serverState struct {
	name      string
	client    *mcpclient.Client
	tools     map[string]mcpclient.Tool
	resources []mcpclient.Resource

	refreshMu  sync.Mutex
	refreshCh  chan struct{}
	inFlightMu sync.Mutex
	inFlight   map[string]*inflightRead
	cacheMu    sync.Mutex
	cache      map[string]cachedResource
	staleSizes map[string]bool
	cacheBytes int
	cacheGen   uint64
}

// VFS is a read-only, dynamically refreshable virtual filesystem implementing billy.Filesystem.
type VFS struct {
	helperBin        string
	socketPath       string
	policy           *policy.Engine
	guard            *guard.Guard
	denyResources    bool
	maxResourceBytes int
	mountedAt        time.Time
	ready            atomic.Bool
	lifeCtx          context.Context
	lifeCancel       context.CancelFunc
	bgWG             sync.WaitGroup

	mu      sync.RWMutex
	root    *node
	servers map[string]*serverState
	order   []string
}

// Options configures VFS startup behavior.
type Options struct {
	HelperBin         string
	SocketPath        string
	Policy            *policy.Engine
	Guard             *guard.Guard
	AllowPartialMount bool
	DenyResources     bool
	MaxResourceBytes  int
}

// New connects to all specified MCP servers, discovers their catalogs, and builds the read-only VFS tree.
func New(ctx context.Context, specs []mcpclient.ServerSpec, opts Options) (*VFS, error) {
	if len(specs) == 0 {
		return nil, errors.New("at least one MCP server is required")
	}
	seenNames := make(map[string]bool, len(specs))
	for _, sp := range specs {
		if sp.Name == "" {
			return nil, errors.New("server name cannot be empty")
		}
		if seenNames[sp.Name] {
			return nil, fmt.Errorf("duplicate server name %q", sp.Name)
		}
		seenNames[sp.Name] = true
	}
	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	v := &VFS{
		helperBin:        opts.HelperBin,
		socketPath:       opts.SocketPath,
		policy:           opts.Policy,
		guard:            opts.Guard,
		denyResources:    opts.DenyResources,
		maxResourceBytes: opts.MaxResourceBytes,
		mountedAt:        time.Now(),
		lifeCtx:          lifeCtx,
		lifeCancel:       lifeCancel,
		servers:          make(map[string]*serverState, len(specs)),
	}

	type connectRes struct {
		spec  mcpclient.ServerSpec
		state *serverState
		err   error
	}
	results := make([]connectRes, len(specs))
	var wg sync.WaitGroup
	for i, spec := range specs {
		wg.Add(1)
		go func(idx int, sp mcpclient.ServerSpec) {
			defer wg.Done()
			st, err := v.connectOne(ctx, sp)
			results[idx] = connectRes{spec: sp, state: st, err: err}
		}(i, spec)
	}
	wg.Wait()

	closeAllResults := func() {
		for _, r := range results {
			if r.state != nil && r.state.client != nil {
				_ = r.state.client.Close()
			}
		}
	}

	v.mu.Lock()
	var connected int
	var errs []string
	for _, r := range results {
		if r.err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", r.spec.Name, r.err))
			if !opts.AllowPartialMount {
				v.mu.Unlock()
				closeAllResults()
				return nil, fmt.Errorf("connect %s: %w", r.spec.Name, r.err)
			}
			fmt.Fprintf(os.Stderr, "mcpvfs: warning: skipping server %s: %v\n", r.spec.Name, r.err)
			continue
		}
		v.servers[r.spec.Name] = r.state
		v.order = append(v.order, r.spec.Name)
		connected++
	}
	if connected == 0 {
		v.mu.Unlock()
		closeAllResults()
		return nil, fmt.Errorf("all MCP servers failed to connect: %s", strings.Join(errs, "; "))
	}

	v.rebuildTreeLocked()
	for _, st := range v.servers {
		v.startRefreshWorker(st)
	}
	v.mu.Unlock()
	v.ready.Store(true)
	return v, nil
}

func (v *VFS) startRefreshWorker(st *serverState) {
	v.bgWG.Add(1)
	go func() {
		defer v.bgWG.Done()
		for {
			select {
			case <-v.lifeCtx.Done():
				return
			case <-st.refreshCh:
				rctx, rcancel := context.WithTimeout(v.lifeCtx, 15*time.Second)
				err := v.RefreshServer(rctx, st.name)
				rcancel()
				if err != nil {
					if v.lifeCtx.Err() == nil {
						fmt.Fprintf(os.Stderr, "mcpvfs: hot refresh %s failed: %v\n", st.name, err)
					}
				} else {
					fmt.Fprintf(os.Stderr, "mcpvfs: hot-refreshed catalog for %s (list_changed)\n", st.name)
				}
			}
		}
	}()
}

func (v *VFS) connectOne(ctx context.Context, spec mcpclient.ServerSpec) (*serverState, error) {
	name := spec.Name
	client, err := mcpclient.Connect(ctx, spec, func(method string, params json.RawMessage) {
		v.handleNotification(name, method, params)
	})
	if err != nil {
		return nil, err
	}
	tools, err := client.ListTools(ctx)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("list tools: %w", err)
	}
	resources, err := client.ListResources(ctx)
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("list resources: %w", err)
	}
	toolMap := make(map[string]mcpclient.Tool, len(tools))
	for _, t := range tools {
		toolMap[t.Name] = t
	}
	return &serverState{
		name:       name,
		client:     client,
		tools:      toolMap,
		resources:  resources,
		refreshCh:  make(chan struct{}, 1),
		inFlight:   make(map[string]*inflightRead),
		cache:      make(map[string]cachedResource),
		staleSizes: make(map[string]bool),
	}, nil
}

func (v *VFS) handleNotification(serverName, method string, params json.RawMessage) {
	if !v.ready.Load() {
		return
	}
	switch method {
	case "notifications/tools/list_changed", "notifications/resources/list_changed":
		v.mu.RLock()
		st := v.servers[serverName]
		v.mu.RUnlock()
		if st != nil {
			// Coalesce burst notifications into the single per-server refresh worker.
			select {
			case st.refreshCh <- struct{}{}:
			default:
			}
		}
	case "notifications/resources/updated":
		var p struct {
			URI string `json:"uri"`
		}
		if json.Unmarshal(params, &p) == nil && p.URI != "" {
			v.mu.RLock()
			st := v.servers[serverName]
			v.mu.RUnlock()
			if st != nil {
				st.invalidateURI(p.URI)
			}
		}
	}
}

// RefreshServer re-fetches tools and resources for one server (serialized per server to avoid out-of-order overwrites)
// and atomically rebuilds the VFS tree.
func (v *VFS) RefreshServer(ctx context.Context, serverName string) error {
	v.mu.RLock()
	st := v.servers[serverName]
	v.mu.RUnlock()
	if st == nil {
		return fmt.Errorf("unknown server %q", serverName)
	}
	st.refreshMu.Lock()
	defer st.refreshMu.Unlock()

	tools, err := st.client.ListTools(ctx)
	if err != nil {
		return err
	}
	resources, err := st.client.ListResources(ctx)
	if err != nil {
		return err
	}
	toolMap := make(map[string]mcpclient.Tool, len(tools))
	for _, t := range tools {
		toolMap[t.Name] = t
	}
	st.clearCache()

	v.mu.Lock()
	defer v.mu.Unlock()
	st.tools = toolMap
	st.resources = resources
	v.rebuildTreeLocked()
	return nil
}

func (v *VFS) Close() {
	v.ready.Store(false)
	if v.lifeCancel != nil {
		v.lifeCancel()
	}
	v.mu.Lock()
	clients := make([]*mcpclient.Client, 0, len(v.servers))
	for _, st := range v.servers {
		clients = append(clients, st.client)
	}
	v.mu.Unlock()

	var wg sync.WaitGroup
	for _, cl := range clients {
		wg.Add(1)
		go func(c *mcpclient.Client) {
			defer wg.Done()
			_ = c.Close()
		}(cl)
	}
	wg.Wait()
	v.bgWG.Wait()
}

// Summary returns human-readable counts for startup logging.
func (v *VFS) Summary() (servers, tools, resources int) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	servers = len(v.servers)
	for _, st := range v.servers {
		for name := range st.tools {
			if v.policy.ToolAllowed(st.name, name) {
				tools++
			}
		}
		for _, res := range st.resources {
			if v.denyResources && !strings.HasPrefix(res.URI, "skill://") {
				continue
			}
			resources++
		}
	}
	return
}

func (v *VFS) rebuildTreeLocked() {
	now := time.Now()
	root := newDir("", now)
	multi := len(v.order) > 1

	toolCounts := make(map[string]int)
	resPathCounts := make(map[string]int)
	skillPathCounts := make(map[string]int)
	for _, sname := range v.order {
		st := v.servers[sname]
		for tname := range st.tools {
			if v.policy.ToolAllowed(sname, tname) {
				toolCounts[sanitizeSegment(tname)]++
			}
		}
		if multi {
			for _, res := range st.resources {
				isSkill := strings.HasPrefix(res.URI, "skill://")
				if v.denyResources && !isSkill {
					continue
				}
				relPath := uriToSegments(res.URI, v.guard)
				if len(relPath) == 0 {
					continue
				}
				if !v.denyResources {
					resPathCounts[strings.Join(relPath, "/")]++
				}
				if isSkill && len(relPath) >= 2 {
					skillPathCounts[strings.Join(relPath[1:], "/")]++
				}
			}
		}
	}

	var searchRows []script.SearchRow
	usedMergedTools := make(map[string]bool)

	for _, sname := range v.order {
		st := v.servers[sname]
		safeSrv := sanitizeSegment(sname)
		var serverRoot *node
		if multi {
			dirName := safeSrv
			if dirName == "tools" || dirName == "resources" || dirName == "skills" || dirName == "search" {
				dirName = "~server-" + dirName
			}
			serverRoot = ensureDir(root, dirName, now)
		}

		toolNames := make([]string, 0, len(st.tools))
		for tname := range st.tools {
			if v.policy.ToolAllowed(sname, tname) {
				toolNames = append(toolNames, tname)
			}
		}
		sort.Strings(toolNames)

		for _, tname := range toolNames {
			tool := st.tools[tname]
			displayTool := tool
			if v.guard.RedactEnabled() {
				if displayTool.Description != "" {
					out, _ := v.guard.RedactBytes([]byte(displayTool.Description))
					displayTool.Description = string(out)
				}
				if len(displayTool.InputSchema) > 0 {
					displayTool.InputSchema = v.guard.RedactSchema(displayTool.InputSchema)
				}
			}
			scriptBytes := script.RenderToolScript(v.helperBin, v.socketPath, sname, displayTool)
			safeName := sanitizeSegment(tname)

			if multi {
				placeFile(serverRoot, []string{"tools", safeName}, scriptBytes, 0o500, now)
			}
			mergedName := safeName
			if multi && (toolCounts[safeName] > 1 || usedMergedTools[mergedName]) {
				mergedName = safeSrv + ":" + safeName
			}
			for usedMergedTools[mergedName] {
				mergedName += "~"
			}
			usedMergedTools[mergedName] = true
			placeFile(root, []string{"tools", mergedName}, scriptBytes, 0o500, now)
			searchRows = append(searchRows, script.SearchRow{
				Path:       "tools/" + mergedName,
				Searchable: strings.ToLower(mergedName + "\x00" + displayTool.Name + "\x00" + displayTool.Description),
			})
		}

		for _, res := range st.resources {
			isSkill := strings.HasPrefix(res.URI, "skill://")
			if v.denyResources && !isSkill {
				continue
			}
			relPath := uriToSegments(res.URI, v.guard)
			if len(relPath) == 0 {
				continue
			}
			safeName := res.Name
			safeURI := v.guard.SanitizeURI(res.URI)
			safeDesc := res.Description
			if v.guard.RedactEnabled() {
				if safeName != "" {
					nOut, _ := v.guard.RedactBytes([]byte(safeName))
					safeName = string(nOut)
				}
				dOut, _ := v.guard.RedactBytes([]byte(safeDesc))
				safeDesc = string(dOut)
			}

			if !v.denyResources {
				if multi {
					placeResource(serverRoot, append([]string{"resources"}, relPath...), sname, res, now)
				}
				mergedRel := relPath
				if multi && resPathCounts[strings.Join(relPath, "/")] > 1 {
					mergedRel = append([]string{safeSrv}, relPath...)
				}
				placeResource(root, append([]string{"resources"}, mergedRel...), sname, res, now)
				resRel := "resources/" + strings.Join(mergedRel, "/")
				searchRows = append(searchRows, script.SearchRow{
					Path:       resRel,
					Searchable: strings.ToLower(resRel + "\x00" + safeName + "\x00" + safeURI + "\x00" + safeDesc),
				})
			}

			if isSkill && len(relPath) >= 2 {
				skillRel := relPath[1:]
				if multi {
					placeResource(serverRoot, append([]string{"skills"}, skillRel...), sname, res, now)
				}
				mergedSkillRel := skillRel
				if multi && skillPathCounts[strings.Join(skillRel, "/")] > 1 {
					mergedSkillRel = append([]string{safeSrv}, skillRel...)
				}
				placeResource(root, append([]string{"skills"}, mergedSkillRel...), sname, res, now)
				if strings.HasSuffix(res.URI, "/SKILL.md") {
					sPath := "skills/" + strings.Join(mergedSkillRel, "/")
					searchRows = append(searchRows, script.SearchRow{
						Path:       sPath,
						Searchable: strings.ToLower(sPath + "\x00" + safeName + "\x00" + safeDesc),
					})
				}
			}
		}
	}

	// Reconcile searchRows in case any leaf resource was promoted to a directory with a ~value child.
	for i := range searchRows {
		if n := lookupNode(root, searchRows[i].Path); n != nil && n.kind == kindDir {
			if _, ok := n.children["~value"]; ok {
				searchRows[i].Path += "/~value"
			}
		}
	}

	sort.Slice(searchRows, func(i, j int) bool { return searchRows[i].Path < searchRows[j].Path })
	searchBytes := script.RenderSearchScript(v.helperBin, searchRows)
	placeFile(root, []string{"search"}, searchBytes, 0o500, now)

	assignInodes(root, "/")
	v.root = root
}

func lookupNode(root *node, relPath string) *node {
	cur := root
	for _, seg := range strings.Split(strings.TrimPrefix(relPath, "/"), "/") {
		if seg == "" {
			continue
		}
		if cur.kind != kindDir {
			return nil
		}
		next, ok := cur.children[seg]
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

func assignInodes(n *node, fullPath string) {
	if fullPath == "/" {
		n.ino = 1
	} else {
		h := fnv.New64a()
		// Include node kind so promoting a leaf file to a directory changes its inode cleanly.
		_, _ = h.Write([]byte{byte(n.kind), ':'})
		_, _ = h.Write([]byte(fullPath))
		id := h.Sum64()
		if id < 2 {
			id += 2
		}
		n.ino = id
	}
	for name, child := range n.children {
		childPath := path.Join(fullPath, name)
		assignInodes(child, childPath)
	}
}

func newDir(name string, modTime time.Time) *node {
	return &node{
		name:     name,
		kind:     kindDir,
		mode:     os.ModeDir | 0o500,
		modTime:  modTime,
		children: make(map[string]*node),
	}
}

func ensureDir(parent *node, name string, modTime time.Time) *node {
	if existing, ok := parent.children[name]; ok && existing.kind == kindDir {
		return existing
	}
	d := newDir(name, modTime)
	parent.children[name] = d
	return d
}

func placeFile(root *node, segments []string, data []byte, perm os.FileMode, modTime time.Time) {
	cur := root
	for _, seg := range segments[:len(segments)-1] {
		cur = ensureDir(cur, seg, modTime)
	}
	leaf := segments[len(segments)-1]
	cur.children[leaf] = &node{
		name:    leaf,
		kind:    kindStaticFile,
		mode:    perm,
		modTime: modTime,
		data:    data,
	}
}

func placeResource(root *node, segments []string, serverName string, res mcpclient.Resource, modTime time.Time) {
	cur := root
	for _, seg := range segments[:len(segments)-1] {
		if existing, ok := cur.children[seg]; ok && existing.kind != kindDir {
			dir := newDir(seg, modTime)
			existing.name = "~value"
			dir.children["~value"] = existing
			cur.children[seg] = dir
			cur = dir
		} else {
			cur = ensureDir(cur, seg, modTime)
		}
	}
	leaf := segments[len(segments)-1]
	if existing, ok := cur.children[leaf]; ok && existing.kind == kindDir {
		cur = existing
		leaf = "~value"
	}
	cur.children[leaf] = &node{
		name:       leaf,
		kind:       kindResource,
		mode:       0o400,
		modTime:    modTime,
		serverName: serverName,
		uri:        res.URI,
		hintSize:   res.Size,
	}
}

func uriToSegments(rawURI string, g *guard.Guard) []string {
	u, err := url.Parse(rawURI)
	if err != nil || u.Scheme == "" {
		return []string{sanitizeSegment(g.RedactSegment(rawURI, rawURI))}
	}
	var segs []string
	segs = append(segs, sanitizeSegment(u.Scheme))
	// Intentionally omit u.User (userinfo credentials) from filesystem paths,
	// and redact host/path/query/fragment segments with per-process salted hashes to avoid collisions.
	redactSeg := func(s string) string {
		return g.RedactSegment(rawURI, s)
	}
	if u.Host != "" {
		segs = append(segs, sanitizeSegment(redactSeg(u.Host)))
	}
	p := strings.TrimPrefix(u.Path, "/")
	if p != "" {
		for _, part := range strings.Split(p, "/") {
			if part == "" {
				segs = append(segs, "~empty")
			} else {
				segs = append(segs, sanitizeSegment(redactSeg(part)))
			}
		}
	} else if u.Opaque != "" {
		segs = append(segs, "~opaque", sanitizeSegment(redactSeg(u.Opaque)))
	}
	if u.RawQuery != "" {
		segs[len(segs)-1] = sanitizeSegment(segs[len(segs)-1] + "~q_" + sanitizeSegment(g.RedactQuerySegment(rawURI, u.RawQuery)))
	}
	if u.Fragment != "" {
		segs[len(segs)-1] = sanitizeSegment(segs[len(segs)-1] + "~f_" + sanitizeSegment(g.RedactQuerySegment(rawURI, u.Fragment)))
	}
	return segs
}

func sanitizeSegment(s string) string {
	if s == "" || s == "." || s == ".." {
		return "~" + s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		// Escape path separators and all ASCII control characters (< 0x20, 0x7f).
		if c == '/' || c == '\\' || c < 0x20 || c == 0x7f {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	out := b.String()
	// Bound segment length below 255 bytes (POSIX NAME_MAX) to prevent ENAMETOOLONG.
	if len(out) > 200 {
		sum := sha256.Sum256([]byte(out))
		// Trim safely on UTF-8 rune boundary.
		trunc := out[:180]
		for len(trunc) > 0 && (trunc[len(trunc)-1]&0xc0) == 0x80 {
			trunc = trunc[:len(trunc)-1]
		}
		out = trunc + "-" + hex.EncodeToString(sum[:6])
	}
	return out
}

func (st *serverState) clearCache() {
	st.cacheMu.Lock()
	for uri := range st.cache {
		st.staleSizes[uri] = true
	}
	st.cache = make(map[string]cachedResource)
	st.cacheBytes = 0
	st.cacheGen++
	st.cacheMu.Unlock()
}

func (st *serverState) invalidateURI(uri string) {
	st.cacheMu.Lock()
	if old, ok := st.cache[uri]; ok {
		st.cacheBytes -= len(old.data)
		delete(st.cache, uri)
	}
	st.staleSizes[uri] = true
	st.cacheGen++
	st.cacheMu.Unlock()
}

func (st *serverState) isSizeStale(uri string) bool {
	st.cacheMu.Lock()
	stale := st.staleSizes[uri]
	st.cacheMu.Unlock()
	return stale
}

func (st *serverState) peekCache(uri string) ([]byte, time.Time, bool) {
	now := time.Now()
	st.cacheMu.Lock()
	defer st.cacheMu.Unlock()
	if entry, ok := st.cache[uri]; ok && now.Before(entry.expiresAt) {
		return entry.data, entry.modTime, true
	}
	return nil, time.Time{}, false
}

func (st *serverState) readResource(waitCtx, fetchCtx context.Context, uri string, g *guard.Guard, pol *policy.Engine, maxBytes int, audit bool) ([]byte, time.Time, error) {
	safeURI := g.SanitizeURI(uri)

	now := time.Now()
	st.cacheMu.Lock()
	if entry, ok := st.cache[uri]; ok && now.Before(entry.expiresAt) {
		st.cacheMu.Unlock()
		if audit && pol != nil {
			pol.RecordAudit(policy.AuditEntry{
				Server:     st.name,
				Tool:       "resource:" + safeURI,
				Decision:   "allow",
				Success:    true,
				Redacted:   entry.redactedCount,
				DurationMs: 0,
			})
		}
		return entry.data, entry.modTime, nil
	}
	startGen := st.cacheGen
	st.cacheMu.Unlock()

	// Coalesce concurrent Stat/Open reads for the same URI (singleflight).
	// The underlying remote fetch runs under fetchCtx (20s) so a shorter Stat() waitCtx (5s)
	// never cancels a concurrent Open() sharing the same singleflight call.
	st.inFlightMu.Lock()
	if call, ok := st.inFlight[uri]; ok {
		st.inFlightMu.Unlock()
		select {
		case <-call.done:
		case <-waitCtx.Done():
			return nil, time.Time{}, waitCtx.Err()
		}
		if call.err != nil {
			return nil, time.Time{}, call.err
		}
		if audit && pol != nil {
			pol.RecordAudit(policy.AuditEntry{
				Server:     st.name,
				Tool:       "resource:" + safeURI,
				Decision:   "allow",
				Success:    true,
				Redacted:   call.redactedCount,
				DurationMs: 0,
			})
		}
		return call.data, call.modTime, nil
	}
	call := &inflightRead{done: make(chan struct{})}
	st.inFlight[uri] = call
	st.inFlightMu.Unlock()

	go func() {
		fctx, fcancel := context.WithTimeout(fetchCtx, 20*time.Second)
		defer fcancel()

		finish := func(d []byte, rc int, mt time.Time, err error) {
			call.data = d
			call.redactedCount = rc
			call.modTime = mt
			call.err = err
			st.inFlightMu.Lock()
			delete(st.inFlight, uri)
			st.inFlightMu.Unlock()
			close(call.done)
		}

		start := time.Now()
		data, err := st.client.ReadResource(fctx, uri)
		if err != nil {
			finish(nil, 0, time.Time{}, err)
			if audit && pol != nil {
				errMsg := err.Error()
				redacted := 0
				if g.RedactEnabled() {
					eOut, n := g.RedactBytes([]byte(errMsg))
					errMsg = string(eOut)
					redacted = n
				}
				if runes := []rune(errMsg); len(runes) > maxErrorMsgLength {
					errMsg = string(runes[:maxErrorMsgLength]) + "... (truncated)"
				}
				pol.RecordAudit(policy.AuditEntry{
					Server:     st.name,
					Tool:       "resource:" + safeURI,
					Decision:   "allow",
					Success:    false,
					Redacted:   redacted,
					DurationMs: time.Since(start).Milliseconds(),
					Error:      errMsg,
				})
			}
			return
		}
		bytesOut := data.Bytes
		if maxBytes > 0 && len(bytesOut) > maxBytes {
			err := fmt.Errorf("%w: %w: resource %s (%d bytes > %d)", os.ErrPermission, errResourceTooLarge, safeURI, len(bytesOut), maxBytes)
			finish(nil, 0, time.Time{}, err)
			if pol != nil {
				pol.RecordAudit(policy.AuditEntry{
					Server:     st.name,
					Tool:       "resource:" + safeURI,
					Decision:   "deny",
					Reason:     "exceeds max-resource-bytes",
					Success:    false,
					DurationMs: time.Since(start).Milliseconds(),
				})
			}
			return
		}
		redactedCount := 0
		// Only apply text/JSON redaction to text-like resources so binary PNG/PDF/ZIP files are never corrupted.
		if g.RedactEnabled() && guard.IsTextLikeBytes(bytesOut, data.MimeType) {
			isJSON := strings.Contains(strings.ToLower(data.MimeType), "json") || looksLikeJSON(bytesOut)
			bytesOut, redactedCount = g.RedactPayload(bytesOut, isJSON)
		}

		fetchedAt := time.Now()
		if len(bytesOut) <= maxCacheBytes {
			st.cacheMu.Lock()
			if st.cacheGen == startGen {
				if old, ok := st.cache[uri]; ok {
					st.cacheBytes -= len(old.data)
					delete(st.cache, uri)
				}
				for k, e := range st.cache {
					if fetchedAt.After(e.expiresAt) {
						st.cacheBytes -= len(e.data)
						delete(st.cache, k)
					}
				}
				for len(st.cache) >= maxCacheEntries || st.cacheBytes+len(bytesOut) > maxCacheBytes {
					for k, e := range st.cache {
						st.cacheBytes -= len(e.data)
						delete(st.cache, k)
						break
					}
					if len(st.cache) == 0 {
						break
					}
				}
				st.cache[uri] = cachedResource{
					data:          bytesOut,
					redactedCount: redactedCount,
					expiresAt:     fetchedAt.Add(resourceCacheTTL),
					modTime:       fetchedAt,
				}
				delete(st.staleSizes, uri)
				st.cacheBytes += len(bytesOut)
			}
			st.cacheMu.Unlock()
		}
		finish(bytesOut, redactedCount, fetchedAt, nil)
	}()

	startWait := time.Now()
	select {
	case <-call.done:
	case <-waitCtx.Done():
		return nil, time.Time{}, waitCtx.Err()
	}
	if call.err != nil {
		return nil, time.Time{}, call.err
	}
	if audit && pol != nil {
		pol.RecordAudit(policy.AuditEntry{
			Server:     st.name,
			Tool:       "resource:" + safeURI,
			Decision:   "allow",
			Success:    true,
			Redacted:   call.redactedCount,
			DurationMs: time.Since(startWait).Milliseconds(),
		})
	}
	return call.data, call.modTime, nil
}

func looksLikeJSON(b []byte) bool {
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) < 2 {
		return false
	}
	first := trimmed[0]
	if first != '{' && first != '[' {
		return false
	}
	return json.Valid(trimmed)
}

func (v *VFS) sanitizeErrorMessage(raw string) (string, int) {
	msg := raw
	redacted := 0
	if v.guard.RedactEnabled() {
		out, n := v.guard.RedactBytes([]byte(msg))
		msg = string(out)
		redacted = n
	}
	runes := []rune(msg)
	if len(runes) > maxErrorMsgLength {
		msg = string(runes[:maxErrorMsgLength]) + "... (truncated)"
	}
	return msg, redacted
}

// Invoke enforces policy, calls the remote MCP tool, applies redaction/spilling on BOTH success
// and error payloads, invalidates cache, and records audit logs.
func (v *VFS) Invoke(ctx context.Context, req rpc.InvokeRequest) rpc.InvokeResponse {
	if err := ctx.Err(); err != nil {
		return rpc.InvokeResponse{Status: "error", Error: err.Error()}
	}
	start := time.Now()
	v.mu.RLock()
	st := v.servers[req.Server]
	var tool mcpclient.Tool
	var hasTool bool
	if st != nil {
		tool, hasTool = st.tools[req.Tool]
	}
	v.mu.RUnlock()

	if st == nil {
		msg := fmt.Sprintf("unknown server %q", req.Server)
		v.policy.RecordAudit(policy.AuditEntry{
			Server:     req.Server,
			Tool:       req.Tool,
			Decision:   "deny",
			Reason:     msg,
			Success:    false,
			DurationMs: time.Since(start).Milliseconds(),
		})
		return rpc.InvokeResponse{Status: "error", Error: msg}
	}
	if !hasTool {
		msg := fmt.Sprintf("unknown tool %q on server %q", req.Tool, req.Server)
		v.policy.RecordAudit(policy.AuditEntry{
			Server:     req.Server,
			Tool:       req.Tool,
			Decision:   "deny",
			Reason:     msg,
			Success:    false,
			DurationMs: time.Since(start).Milliseconds(),
		})
		return rpc.InvokeResponse{Status: "error", Error: msg}
	}

	if err := v.policy.Authorize(ctx, policy.HookRequest{
		Server:      req.Server,
		Tool:        req.Tool,
		Arguments:   req.Arguments,
		Annotations: tool.Annotations,
	}); err != nil {
		errMsg, redacted := v.sanitizeErrorMessage(err.Error())
		v.policy.RecordAudit(policy.AuditEntry{
			Server:     req.Server,
			Tool:       req.Tool,
			Decision:   "deny",
			Reason:     errMsg,
			Success:    false,
			Redacted:   redacted,
			DurationMs: time.Since(start).Milliseconds(),
		})
		return rpc.InvokeResponse{Status: "error", Error: errMsg}
	}

	res, err := st.client.CallTool(ctx, req.Tool, req.Arguments)
	// Tool calls may mutate remote state; always clear that server's resource cache.
	st.clearCache()

	if err != nil {
		rawErr := []byte(err.Error())
		// Apply spill guard to oversized or --spill-always transport/RPC errors as well.
		if v.guard.ShouldSpill(req.Server, req.Tool, len(rawErr)) {
			if receipt, spillErr := v.guard.Spill(req.Server, req.Tool, rawErr, false); spillErr == nil {
				v.policy.RecordAudit(policy.AuditEntry{
					Server:     req.Server,
					Tool:       req.Tool,
					Decision:   "allow",
					Success:    false,
					Spilled:    true,
					Redacted:   receipt.Redacted,
					DurationMs: time.Since(start).Milliseconds(),
					Error:      "spilled error payload",
				})
				rawReceipt, _ := json.Marshal(receipt)
				return rpc.InvokeResponse{Status: "error", Body: rawReceipt}
			}
		}
		errMsg, redacted := v.sanitizeErrorMessage(err.Error())
		v.policy.RecordAudit(policy.AuditEntry{
			Server:     req.Server,
			Tool:       req.Tool,
			Decision:   "allow",
			Success:    false,
			Redacted:   redacted,
			DurationMs: time.Since(start).Milliseconds(),
			Error:      errMsg,
		})
		return rpc.InvokeResponse{Status: "error", Error: errMsg}
	}

	var payload []byte
	isJSON := true
	trimmedStructured := bytes.TrimSpace(res.StructuredContent)
	hasStructured := len(trimmedStructured) > 0 && !bytes.Equal(trimmedStructured, []byte("null"))
	if res.IsError {
		payload, _ = json.Marshal(res)
	} else if hasStructured {
		payload = trimmedStructured
	} else if len(res.Content) == 1 && res.Content[0].Type == "text" && len(res.Content[0].Annotations) == 0 {
		rawText := []byte(res.Content[0].Text)
		if looksLikeJSON(rawText) {
			payload = bytes.TrimSpace(rawText)
			isJSON = true
		} else {
			payload = rawText
			isJSON = false
		}
	} else {
		payload, _ = json.Marshal(res.Content)
	}

	status := "json"
	if res.IsError {
		status = "error"
	} else if !isJSON {
		status = "text"
	}

	// Apply spill guard to BOTH normal and isError payloads so errors cannot bypass data-plane limits.
	if v.guard.ShouldSpill(req.Server, req.Tool, len(payload)) {
		receipt, spillErr := v.guard.Spill(req.Server, req.Tool, payload, isJSON)
		if spillErr != nil {
			errMsg, _ := v.sanitizeErrorMessage(spillErr.Error())
			v.policy.RecordAudit(policy.AuditEntry{
				Server:     req.Server,
				Tool:       req.Tool,
				Decision:   "allow",
				Success:    false,
				DurationMs: time.Since(start).Milliseconds(),
				Error:      errMsg,
			})
			return rpc.InvokeResponse{Status: "error", Error: errMsg}
		}
		v.policy.RecordAudit(policy.AuditEntry{
			Server:     req.Server,
			Tool:       req.Tool,
			Decision:   "allow",
			Success:    !res.IsError,
			Spilled:    true,
			Redacted:   receipt.Redacted,
			DurationMs: time.Since(start).Milliseconds(),
		})
		rawReceipt, _ := json.Marshal(receipt)
		if res.IsError {
			return rpc.InvokeResponse{Status: "error", Body: rawReceipt}
		}
		return rpc.InvokeResponse{Status: "json", Body: rawReceipt}
	}

	// Apply structured JSON-safe redaction to BOTH normal and isError payloads.
	redactedCount := 0
	if v.guard.RedactEnabled() {
		payload, redactedCount = v.guard.RedactPayload(payload, isJSON)
	}
	v.policy.RecordAudit(policy.AuditEntry{
		Server:     req.Server,
		Tool:       req.Tool,
		Decision:   "allow",
		Success:    !res.IsError,
		Redacted:   redactedCount,
		DurationMs: time.Since(start).Milliseconds(),
	})

	if status == "text" {
		return rpc.InvokeResponse{Status: "text", Text: string(payload)}
	}
	return rpc.InvokeResponse{Status: status, Body: payload}
}

// --- billy.Filesystem read-only implementation ---

func (v *VFS) resolve(filename string) (*node, error) {
	cleaned := path.Clean("/" + strings.TrimPrefix(filename, "/"))
	v.mu.RLock()
	defer v.mu.RUnlock()
	cur := v.root
	if cleaned == "/" {
		return cur, nil
	}
	for _, seg := range strings.Split(strings.TrimPrefix(cleaned, "/"), "/") {
		if cur.kind != kindDir {
			return nil, os.ErrNotExist
		}
		next, ok := cur.children[seg]
		if !ok {
			return nil, os.ErrNotExist
		}
		cur = next
	}
	return cur, nil
}

func (v *VFS) resolveResourceBytes(n *node, audit bool) ([]byte, time.Time, error) {
	v.mu.RLock()
	st := v.servers[n.serverName]
	v.mu.RUnlock()
	if st == nil {
		return nil, time.Time{}, os.ErrNotExist
	}
	base := v.lifeCtx
	if base == nil {
		base = context.Background()
	}
	timeout := 20 * time.Second
	if !audit {
		// Shorter wait timeout for Stat() size prefetch without cancelling the underlying 20s singleflight fetch.
		timeout = 5 * time.Second
	}
	waitCtx, cancel := context.WithTimeout(base, timeout)
	defer cancel()
	return st.readResource(waitCtx, base, n.uri, v.guard, v.policy, v.maxResourceBytes, audit)
}

func (v *VFS) Open(filename string) (billy.File, error) {
	return v.openInternal(filename, os.O_RDONLY, true)
}

// OpenForMaterialize opens a VFS file during --dir-mode startup materialization without recording
// fake agent-initiated "allow" audit log entries.
func (v *VFS) OpenForMaterialize(filename string) (billy.File, error) {
	return v.openInternal(filename, os.O_RDONLY, false)
}

func (v *VFS) OpenFile(filename string, flag int, _ os.FileMode) (billy.File, error) {
	return v.openInternal(filename, flag, true)
}

func (v *VFS) openInternal(filename string, flag int, audit bool) (billy.File, error) {
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0 {
		return nil, errReadOnly
	}
	n, err := v.resolve(filename)
	if err != nil {
		return nil, err
	}
	if n.kind == kindDir {
		return nil, errIsDir
	}
	var data []byte
	if n.kind == kindStaticFile {
		data = n.data
	} else {
		data, _, err = v.resolveResourceBytes(n, audit)
		if err != nil {
			return nil, err
		}
	}
	return &memFile{name: path.Clean("/" + filename), reader: bytes.NewReader(data)}, nil
}

func (v *VFS) Stat(filename string) (os.FileInfo, error) {
	n, err := v.resolve(filename)
	if err != nil {
		return nil, err
	}
	return v.fileInfo(n, true)
}

func (v *VFS) Lstat(filename string) (os.FileInfo, error) {
	return v.Stat(filename)
}

func (v *VFS) ReadDir(dirname string) ([]os.FileInfo, error) {
	n, err := v.resolve(dirname)
	if err != nil {
		return nil, err
	}
	if n.kind != kindDir {
		return nil, errNotDir
	}
	v.mu.RLock()
	kids := make([]*node, 0, len(n.children))
	for _, child := range n.children {
		kids = append(kids, child)
	}
	v.mu.RUnlock()

	sort.Slice(kids, func(i, j int) bool { return kids[i].name < kids[j].name })
	infos := make([]os.FileInfo, 0, len(kids))
	for _, k := range kids {
		// Avoid synchronous remote fetches for every uncached file during ReadDir.
		fi, _ := v.fileInfo(k, false)
		infos = append(infos, fi)
	}
	return infos, nil
}

func (v *VFS) fileInfo(n *node, allowFetch bool) (os.FileInfo, error) {
	size := int64(len(n.data))
	modTime := n.modTime
	if n.kind == kindResource {
		v.mu.RLock()
		st := v.servers[n.serverName]
		v.mu.RUnlock()
		if st != nil {
			if data, mt, ok := st.peekCache(n.uri); ok {
				size = int64(len(data))
				modTime = mt
			} else if allowFetch && (v.guard.RedactEnabled() || n.hintSize <= 0 || st.isSizeStale(n.uri) || (v.maxResourceBytes > 0 && n.hintSize > int64(v.maxResourceBytes))) {
				// Stat prefetch must NOT record an allow audit entry,
				// but MUST propagate --max-resource-bytes rejections instead of returning size=0!
				data, mt, err := v.resolveResourceBytes(n, false)
				if err != nil {
					if errors.Is(err, errResourceTooLarge) {
						return nil, os.ErrPermission
					}
				} else {
					size = int64(len(data))
					modTime = mt
				}
			} else if n.hintSize > 0 {
				size = n.hintSize
			}
		}
	}
	return fileInfo{
		ino:     n.ino,
		name:    n.name,
		size:    size,
		mode:    n.mode,
		modTime: modTime,
		isDir:   n.kind == kindDir,
	}, nil
}

func (v *VFS) Join(elem ...string) string  { return path.Join(elem...) }
func (v *VFS) Root() string                { return "/" }
func (v *VFS) Capabilities() billy.Capability { return billy.ReadCapability }

// Read-only mutations return EROFS / permission denied.
func (v *VFS) Create(string) (billy.File, error)             { return nil, errReadOnly }
func (v *VFS) Rename(string, string) error                   { return errReadOnly }
func (v *VFS) Remove(string) error                           { return errReadOnly }
func (v *VFS) TempFile(string, string) (billy.File, error)   { return nil, errReadOnly }
func (v *VFS) MkdirAll(string, os.FileMode) error            { return errReadOnly }
func (v *VFS) Symlink(string, string) error                  { return errReadOnly }
func (v *VFS) Readlink(string) (string, error)               { return "", errInvalid }
func (v *VFS) Chroot(string) (billy.Filesystem, error)       { return nil, errors.New("chroot not supported") }

type fileInfo struct {
	ino     uint64
	name    string
	size    int64
	mode    os.FileMode
	modTime time.Time
	isDir   bool
}

func (fi fileInfo) Name() string       { return fi.name }
func (fi fileInfo) Size() int64        { return fi.size }
func (fi fileInfo) Mode() os.FileMode  { return fi.mode }
func (fi fileInfo) ModTime() time.Time { return fi.modTime }
func (fi fileInfo) IsDir() bool        { return fi.isDir }
func (fi fileInfo) Sys() any           { return sysStat(fi.ino, fi.isDir) }

type memFile struct {
	name   string
	reader *bytes.Reader
	mu     sync.Mutex
}

func (f *memFile) Name() string                               { return f.name }
func (f *memFile) Write([]byte) (int, error)                  { return 0, errReadOnly }
func (f *memFile) Truncate(int64) error                       { return errReadOnly }
func (f *memFile) Lock() error                                { return nil }
func (f *memFile) Unlock() error                              { return nil }
func (f *memFile) Close() error                               { return nil }
func (f *memFile) Read(p []byte) (int, error)                 { f.mu.Lock(); defer f.mu.Unlock(); return f.reader.Read(p) }
func (f *memFile) ReadAt(p []byte, off int64) (int, error)    { return f.reader.ReadAt(p, off) }
func (f *memFile) Seek(off int64, whence int) (int64, error)  { f.mu.Lock(); defer f.mu.Unlock(); return f.reader.Seek(off, whence) }

var (
	_ billy.Filesystem = (*VFS)(nil)
	_ fs.FileInfo      = fileInfo{}
	_ io.ReaderAt      = (*memFile)(nil)
)
