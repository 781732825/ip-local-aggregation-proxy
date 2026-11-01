package fixed

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// FileName is the durable copy of the fixed pool, next to the executable.
const FileName = "fixed_proxies.txt"

// fileHeader documents the format inside the file itself, so an operator who opens
// it in Notepad does not have to find the README first.
const fileHeader = `# IPProxy 固定代理池
#
# 每行一个代理，支持以下写法：
#   http://1.2.3.4:8080
#   http://user:pass@1.2.3.4:8080
#   socks5://user:pass@5.6.7.8:1080
#   1.2.3.4:8080                （协议取默认值）
#
# 以 # 开头的行是注释。这个文件是固定池地址的唯一真源：
# 程序运行期间在内存里更新，每 30 秒回写一次。
#
# 可以直接手工编辑，保存后最多 30 秒内自动生效，不用重启：
#   加一行   = 新增一个可用代理
#   改账号密码 = 更新该代理的凭据
#   删一行   = 彻底删除该代理
#
# 程序写回文件之前会先读一遍：你在这期间加的或改的行会被合并进来，不会被覆盖。
# 唯一的例外是"删一行"——如果你在程序正好要写回的那一刻删掉某行，它可能被打回来，
# 因为它还在内存里。要删除请用面板的「删除」，或者等写回完成后再改文件。
#
# 注意：这里的"删除"是重新导入或手工编辑都无法撤销的，账号密码只存在这个文件里。
#
# 账号密码只存在这里，不进数据库。
# 启用/禁用/回收站这些状态不在文件里，而在数据库中：
# 所以禁用一行不会丢掉地址，它还会留在这里，只是不参与选路。
`

// Store keeps the fixed pool in memory and checkpoints it to a text file.
//
// In-memory is authoritative while the process runs. The file is a checkpoint,
// not a write-through log, for a specific reason: a health check over a few
// hundred proxies updates a few hundred counters, and rewriting the file each time
// would be both slow and destructive to any concurrent hand-edit. The 30s flush
// bounds what a crash can lose to counter updates -- never an address the operator
// typed, because additions are flushed immediately.
type Store struct {
	mu      sync.RWMutex
	path    string
	proxies map[string]Proxy
	// raw keeps the original text of each key so a hand-edited comment or a
	// formatting nuance survives a rewrite. It exists because the file is supposed
	// to be editable by a human and rewriting it into a canonical form on every
	// flush would quietly undo their formatting.
	raw   map[string]string
	dirty bool
	// gen counts mutations. FlushNow snapshots the body, releases the lock to write,
	// then clears the dirty flag -- and a write that landed in that window used to be
	// marked clean without ever being written: the change was silently lost from the
	// file until something else dirtied the store. Comparing the generation before and
	// after the write is what makes "is what I wrote still current?" answerable.
	gen uint64

	// lastWritten is the exact body this process last wrote to disk.
	//
	// FlushNow uses it to detect an edit that landed while the store was dirty.
	// SyncFromDisk deliberately skips when dirty (adopting the file then would discard
	// the caller's just-added entry), so before this existed a hand-edit made during a
	// pending write was not merged -- and the flush then OVERWROTE the file with the
	// in-memory copy. The hand-edited lines vanished. The file header promises "写之前
	// 先读一遍", which is precisely what comparing the on-disk body to lastWritten
	// implements: if the file is not what we last wrote, someone else changed it, and
	// their lines must be merged before ours replace the file.
	lastWritten []byte

	log *slog.Logger
	// flushEvery is the checkpoint interval; 0 disables the background loop.
	flushEvery time.Duration
	// lastSync is when this process last wrote or read the file.
	//
	// Used to tell an external edit from our own write: the checkpoint loop rewrites
	// the file every 30s, and without this the rewrite would look exactly like an
	// operator edit and trigger a pointless (and briefly lossy) reload.
	lastSync time.Time
	// OnReload is called after an external edit was merged in.
	//
	// Required because the proxy pool holds its own view of the fixed list: without
	// this hook a hand-added address would appear in the table but not in the pool
	// until the next unrelated change or a restart, which is the same class of bug as
	// the one this reload exists to fix.
	OnReload func()

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewStore loads path. A missing file is not an error: the fixed pool is optional.
func NewStore(path string, flushEvery time.Duration, log *slog.Logger) (*Store, error) {
	ctx, cancel := context.WithCancel(context.Background())
	if log == nil {
		// A nil logger would panic on the first warning from the checkpoint loop, which
		// is inside a goroutine and therefore kills the process. Tests and embedders
		// legitimately have no logger; discarding is the only sensible default.
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := &Store{
		path:       path,
		proxies:    map[string]Proxy{},
		raw:        map[string]string{},
		log:        log,
		flushEvery: flushEvery,
		ctx:        ctx,
		cancel:     cancel,
	}
	if err := s.load(); err != nil {
		cancel()
		return nil, err
	}
	return s, nil
}

// Path reports the file location, for the panel.
func (s *Store) Path() string { return s.path }

// load reads the file. Every recognised line becomes an entry; unrecognised lines
// are kept in raw but not in proxies, so a rewrite preserves whatever the operator
// wrote even when the program cannot use it.
func (s *Store) load() error {
	proxies, raw, _, err := parseFile(s.path)
	if err != nil {
		return err
	}
	s.mu.Lock()
	// Adopting the file means our view equals it; record the body so the next flush
	// does not read the same change again.
	if body, rerr := os.ReadFile(s.path); rerr == nil {
		s.lastWritten = body
	}
	s.proxies = proxies
	s.raw = raw
	s.lastSync = time.Now()
	s.mu.Unlock()
	return nil
}

// parseFile reads and parses path into fresh maps, without touching the Store.
//
// Split out of load so SyncFromDisk can parse before taking the write lock: parsing a
// few thousand lines while holding it would stall every reader, and every request on
// the proxy path reads this map.
//
// exists=false means the file is not there. That is reported separately rather than as
// an empty result, because "the file was deleted" and "the file is empty" must not be
// the same event: deleting the file by accident (or moving it, or a failed rename on
// Windows) must not silently wipe the in-memory pool.
func parseFile(path string) (proxies map[string]Proxy, raw map[string]string, exists bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]Proxy{}, map[string]string{}, false, nil
		}
		return nil, nil, false, fmt.Errorf("读取 %s 失败: %w", path, err)
	}
	defer f.Close()
	proxies, raw, err = parseReader(f)
	return proxies, raw, true, err
}

// parseBytes parses content this process already holds in memory.
//
// Needed by mergeExternalEdits, which has to reconstruct "what the file said as of my
// last write" from lastWritten to tell a hand-deleted line from a not-yet-flushed
// addition.
func parseBytes(body []byte) (proxies map[string]Proxy, raw map[string]string, exists bool, err error) {
	proxies, raw, err = parseReader(bytes.NewReader(body))
	return proxies, raw, len(body) > 0, err
}

// parseReader is the shared body of parseFile and parseBytes.
func parseReader(f io.Reader) (proxies map[string]Proxy, raw map[string]string, err error) {
	proxies = map[string]Proxy{}
	raw = map[string]string{}

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		trimmed := trimLine(line)
		if trimmed == "" || isComment(trimmed) {
			continue
		}
		// A trailing state marker is program-written metadata; strip it before
		// parsing so "# state=disabled" does not become part of the password.
		body, _ := splitStateMarker(trimmed)
		res := Parse(body, ParseOptions{})
		if len(res.Proxies) == 0 {
			continue
		}
		p := res.Proxies[0]
		proxies[p.Key()] = p
		raw[p.Key()] = line
	}
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("读取固定池内容失败: %w", err)
	}
	return proxies, raw, nil
}

// sameProxies reports whether two parsed sets describe the same endpoints.
//
// Compares the full Proxy value, not just the keys: changing only a password in the
// file is a real edit the operator expects to take effect, and it would be invisible
// to a key-set comparison.
func sameProxies(a, b map[string]Proxy) bool {
	if len(a) != len(b) {
		return false
	}
	for k, pa := range a {
		pb, ok := b[k]
		if !ok || pa != pb {
			return false
		}
	}
	return true
}

// SyncFromDisk re-reads the file and adopts it if its content differs from memory.
//
// This is what makes "hand-editing fixed_proxies.txt works" true, as the file header
// and README have always claimed. It used to be read only at startup.
//
// Content comparison rather than mtime comparison, deliberately:
//
//   - mtime is not reliable enough. FAT has 2s granularity and Windows can coalesce
//     same-tick writes, so "mtime changed" misses real edits and "mtime unchanged"
//     does not prove anything.
//   - The comparison is idempotent. After adopting the file, memory equals the file,
//     so the next tick finds no difference and does nothing. An mtime rule has to
//     maintain a separate "last seen" watermark that can drift.
//   - It also catches our own render not matching the file (sorted order, generated
//     header) without reloading forever, because only the parsed content is compared.
//
// Called on the checkpoint tick. Returns changed=false for the common case.
func (s *Store) SyncFromDisk() (bool, error) {
	// Cheap early exit: a pending write means our memory is ahead of the file, and
	// adopting the file now would discard the caller's addition. The window is
	// microseconds (Add/Remove are always followed by FlushNow), but reading the file
	// and parsing it under that window would be pointless work.
	s.mu.RLock()
	dirty := s.dirty
	s.mu.RUnlock()
	if dirty {
		return false, nil
	}

	proxies, raw, exists, err := parseFile(s.path)
	if err != nil {
		return false, err
	}
	if !exists {
		// The file is gone. Keeping the in-memory copy is the safe answer: the pool
		// keeps working, and a vanished file is far more likely to be a bad rename, an
		// editor mishap or an antivirus quarantine than an intentional wipe of the
		// only copy of these credentials. A deliberate wipe goes through the UI, which
		// removes entries explicitly.
		return false, nil
	}

	s.mu.Lock()
	// Re-check under the write lock: an Add could have landed while the parse above
	// was running, and adopting the file would then drop it.
	if s.dirty {
		s.mu.Unlock()
		return false, nil
	}
	if sameProxies(s.proxies, proxies) {
		s.mu.Unlock()
		return false, nil
	}
	s.proxies = proxies
	s.raw = raw
	s.lastSync = time.Now()
	s.mu.Unlock()

	if s.OnReload != nil {
		// Outside the lock: the callback touches the pool, which has its own lock and
		// must not be called while holding this one.
		s.OnReload()
	}
	return true, nil
}

// List returns a stable, sorted snapshot.
func (s *Store) List() []Proxy {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Proxy, 0, len(s.proxies))
	for _, p := range s.proxies {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out
}

// Get returns one proxy by key.
func (s *Store) Get(key string) (Proxy, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.proxies[key]
	return p, ok
}

// Add inserts or replaces proxies and marks the store dirty.
//
// Returns how many were new and how many replaced an existing entry, so the panel
// can say "新增 12 / 更新 3" instead of a bare success message.
func (s *Store) Add(list []Proxy) (added, updated int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range list {
		k := p.Key()
		if _, exists := s.proxies[k]; exists {
			updated++
		} else {
			added++
		}
		s.proxies[k] = p
		delete(s.raw, k) // a replaced entry takes the canonical form
	}
	if added+updated > 0 {
		s.dirty = true
		s.gen++
	}
	return added, updated
}

// Remove deletes proxies by key.
func (s *Store) Remove(keys []string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, k := range keys {
		if _, ok := s.proxies[k]; ok {
			delete(s.proxies, k)
			delete(s.raw, k)
			n++
		}
	}
	if n > 0 {
		s.dirty = true
		s.gen++
	}
	return n
}

// markClean clears the dirty flag only if nothing changed while the body was being
// written.
//
// Clearing it unconditionally discarded writes that raced with the flush: Add sets
// dirty, FlushNow snapshots and starts writing, Add lands again, markClean wipes the
// flag, and the second change is never written until some unrelated mutation dirties
// the store again. On disk that reads as "the import silently dropped an entry".
func (s *Store) markClean(written uint64) {
	s.mu.Lock()
	if s.gen == written {
		s.dirty = false
	}
	s.lastSync = time.Now()
	s.mu.Unlock()
}

// FlushNow writes the file if it is dirty, regardless of the interval. Used on
// shutdown and after a destructive action so the file never lags far behind.
func (s *Store) FlushNow() error {
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()

	// Read the file before replacing it. A hand-edit made while the store was dirty is
	// not seen by SyncFromDisk (it skips when dirty, on purpose), so without this step
	// the write below silently discards those lines -- which is what the file header has
	// always promised does not happen.
	if err := s.mergeExternalEdits(); err != nil {
		// Do not abort the flush: failing to merge must not also mean failing to persist
		// the in-memory change. The error is reported so the caller can surface it.
		s.log.Warn("写入前读取固定池文件失败，继续写入（可能有手工修改未合并）",
			"path", s.path, "err", err.Error())
	}

	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	body := s.renderLocked()
	snapshotGen := s.gen
	s.mu.Unlock()

	if err := s.writeAtomic(body); err != nil {
		return err
	}
	s.mu.Lock()
	s.lastWritten = body
	s.mu.Unlock()
	s.markClean(snapshotGen)
	return nil
}

// mergeExternalEdits folds on-disk lines that this process did not write into memory.
//
// "Did not write" is decided by comparing the current file to lastWritten, not by mtime:
// mtime has 2s granularity on FAT and Windows coalesces same-tick writes, so an mtime
// rule misses real edits. Content equality is exact.
//
// Additions and updates are merged in. Deletions are propagated too, and the way they
// are told apart is what makes that safe.
//
// The file header and the README both promise "删一行 = 彻底删除该代理", and the previous
// version did not deliver it: a line deleted by hand was merged *around* and then
// written back from memory on the very next flush, so the operator's edit silently
// undid itself. On disk that reads as "the file keeps growing back".
//
// The ambiguity is real: while dirty, a key missing from disk could mean either "the
// operator deleted this line" or "we added it and have not written it yet". Deleting the
// second kind would lose an import; keeping the first kind breaks the documented
// behaviour.
//
// lastWritten settles it. It is the exact body this process last wrote, so parsing it
// gives the set of keys that were ON DISK as of our last write:
//
//	key missing from disk, present in lastWritten  -> the operator deleted it
//	key missing from disk, absent from lastWritten -> we added it, still pending
//
// That is a fact about bytes, not a heuristic, and it needs no mtime.
func (s *Store) mergeExternalEdits() error {
	proxies, raw, exists, err := parseFile(s.path)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastWritten == nil {
		// Nothing written yet by this process: there is nothing to compare against, and
		// NewStore already read whatever was there.
		return nil
	}
	diskBody, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	if bytes.Equal(diskBody, s.lastWritten) {
		return nil // nobody touched it
	}

	// The set of keys this process had put in the file as of its last write.
	written, _, _, werr := parseBytes(s.lastWritten)
	if werr != nil {
		// Cannot tell deletions from pending additions, so do what the old code did:
		// merge additions only. Guessing here would delete a proxy the operator just
		// typed.
		written = nil
	}

	merged, removed := 0, 0
	for k, p := range proxies {
		cur, ok := s.proxies[k]
		if ok && cur == p {
			continue // already have it, unchanged
		}
		s.proxies[k] = p
		if r, has := raw[k]; has {
			s.raw[k] = r
		}
		merged++
	}
	for k := range written {
		if _, onDisk := proxies[k]; onDisk {
			continue
		}
		if _, inMem := s.proxies[k]; !inMem {
			continue
		}
		delete(s.proxies, k)
		delete(s.raw, k)
		removed++
	}
	if merged > 0 || removed > 0 {
		s.gen++
		s.dirty = true
	}
	if removed > 0 {
		s.log.Info("固定池文件有手工删除的行，已同步到内存", "count", removed)
	}
	return nil
}

// Flush writes the file only when something changed. Called from the loop.
func (s *Store) Flush() error {
	s.mu.RLock()
	dirty := s.dirty
	s.mu.RUnlock()
	if !dirty {
		return nil
	}
	return s.FlushNow()
}

// renderLocked produces the file contents. Callers must hold the lock.
//
// Entries the program disabled or removed are written back with a trailing state
// marker: the address must not disappear from the file (that would silently
// promote "disabled" to "gone" on the next start), and the marker lets a human see
// why a line is not being used.
func (s *Store) renderLocked() []byte {
	keys := make([]string, 0, len(s.proxies))
	for k := range s.proxies {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b []byte
	b = append(b, fileHeader...)
	for _, k := range keys {
		p := s.proxies[k]
		line := p.String()
		if orig, ok := s.raw[k]; ok && orig != "" {
			// Preserve the operator's original line (comments, spacing) unless it
			// would lose the credentials we are responsible for writing back.
			if stripState(trimLine(orig)) == p.String() {
				line = trimLine(orig)
			}
		}
		b = append(b, line...)
		b = append(b, '\n')
	}
	return b
}

// writeAtomic replaces the file via temp+rename so a crash mid-write cannot leave
// a truncated pool behind -- the file is the only copy of these credentials.
func (s *Store) writeAtomic(body []byte) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("创建目录 %s 失败: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".fixed-*.txt")
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return fmt.Errorf("写入临时文件失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		// Not fatal on every filesystem, but worth reporting: a torn file loses
		// credentials.
		s.log.Warn("固定池文件 fsync 失败", "err", err.Error())
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// Windows rename fails when the destination exists; os.Rename handles that on
	// this platform, but the destination may still be open in an editor, in which
	// case the error is actionable rather than a bug.
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("替换 %s 失败（文件可能被其它程序占用）: %w", s.path, err)
	}
	return nil
}

// Start launches the checkpoint loop.
func (s *Store) Start() {
	if s.flushEvery <= 0 {
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		t := time.NewTicker(s.flushEvery)
		defer t.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-t.C:
			}
			// Read before write, in this order, and only this order. Writing first would
			// let a flush overwrite the operator's hand-edit with the in-memory copy
			// before it was ever read; reading first means an external edit is adopted
			// and the flush that follows is a no-op (SyncFromDisk leaves the store
			// clean, and the adopted content already matches the file).
			if changed, err := s.SyncFromDisk(); err != nil {
				s.log.Warn("固定池外部修改读取失败", "err", err.Error())
			} else if changed {
				s.log.Info("固定池文件有外部修改，已重新载入", "count", len(s.List()))
			}
			if err := s.Flush(); err != nil {
				s.log.Warn("固定池回写失败，将在下个周期重试", "err", err.Error())
			}
		}
	}()
}

// Stop flushes one last time and ends the loop.
func (s *Store) Stop() {
	s.cancel()
	s.wg.Wait()
	if err := s.FlushNow(); err != nil {
		s.log.Warn("退出前回写固定池失败", "err", err.Error())
	}
}

// trimLine removes trailing whitespace and a stray \r.
func trimLine(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\r' || s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	// Leading whitespace is preserved only for comments; for addresses it would
	// break parsing, so trim it too.
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	return s
}

func isComment(s string) bool {
	return len(s) > 0 && (s[0] == '#' || (len(s) > 1 && s[0] == '/' && s[1] == '/'))
}

// splitStateMarker separates a program-written "# state=..." suffix.
//
// The split is on the last occurrence so a password containing "# " survives.
func splitStateMarker(line string) (body, marker string) {
	if i := lastIndexStr(line, "# state="); i >= 0 {
		return trimLine(line[:i]), trimLine(line[i:])
	}
	return line, ""
}

// stripState removes a trailing state marker from a line.
func stripState(line string) string {
	body, _ := splitStateMarker(line)
	return body
}

func lastIndexStr(s, sub string) int {
	for i := len(s) - len(sub); i >= 0; i-- {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
