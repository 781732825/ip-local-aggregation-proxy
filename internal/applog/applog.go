package applog

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Line is one captured log record for the web panel.
type Line struct {
	TS    time.Time `json:"ts"`
	Level string    `json:"level"`
	Msg   string    `json:"msg"`
	// Seq is a monotonic counter assigned by the Ring on Add.
	//
	// The SSE endpoint needs it to resume from where a dropped connection stopped.
	// Without a sequence number the only way to fill the gap is to replay the whole
	// tail, which is what made every reconnect of the log panel duplicate 200 lines.
	//
	// Zero means "not assigned" (a Line built by hand, e.g. in a test).
	Seq uint64 `json:"seq"`
}

// Ring is a fixed-size in-memory buffer of recent log lines.
type Ring struct {
	mu    sync.RWMutex
	buf   []Line
	start int
	n     int
	// next is the sequence number the next Add will use. It never resets, so a
	// client can tell "nothing new" from "everything was rotated away".
	next uint64
	subs map[chan Line]struct{}
}

func NewRing(size int) *Ring {
	if size <= 0 {
		size = 2000
	}
	return &Ring{buf: make([]Line, size), subs: map[chan Line]struct{}{}}
}

func (r *Ring) Add(l Line) {
	r.mu.Lock()
	r.next++
	l.Seq = r.next
	r.buf[(r.start+r.n)%len(r.buf)] = l
	if r.n < len(r.buf) {
		r.n++
	} else {
		r.start = (r.start + 1) % len(r.buf)
	}
	subs := make([]chan Line, 0, len(r.subs))
	for c := range r.subs {
		subs = append(subs, c)
	}
	r.mu.Unlock()
	for _, c := range subs {
		select {
		case c <- l:
		default:
		}
	}
}

// Tail returns up to n most recent lines, newest last.
func (r *Ring) Tail(n int) []Line {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if n <= 0 || n > r.n {
		n = r.n
	}
	out := make([]Line, 0, n)
	for i := r.n - n; i < r.n; i++ {
		out = append(out, r.buf[(r.start+i)%len(r.buf)])
	}
	return out
}

// Subscribe returns a channel of live lines plus an unsubscribe func.
// Since returns the buffered lines whose Seq is greater than after, oldest first.
//
// This is what makes an SSE reconnect incremental: the client sends the last Seq it saw
// and gets only what it missed. Replaying the whole tail on every reconnect is how the
// panel ended up showing the same 200 lines repeatedly after the stream was cut.
//
// When after is older than anything still buffered the result starts at the oldest line
// available. That is a gap the client cannot detect on its own, which is why the first
// line of a resumed feed carries its Seq: a client that cares can compare it with the id
// it asked for and notice the shortfall.
func (r *Ring) Since(after uint64) []Line {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Line, 0, r.n)
	for i := 0; i < r.n; i++ {
		l := r.buf[(r.start+i)%len(r.buf)]
		if l.Seq > after {
			out = append(out, l)
		}
	}
	return out
}

// LastSeq reports the highest sequence number handed out, 0 when nothing was ever added.
func (r *Ring) LastSeq() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.n == 0 {
		return 0
	}
	return r.buf[(r.start+r.n-1)%len(r.buf)].Seq
}

// Subscribe returns a channel of live lines plus an unsubscribe func.
//
// The unsubscribe func must be called exactly once and must be the LAST thing the
// caller does with the channel. That is a real constraint, not a formality: closing a
// channel while another goroutine sends on it is a data race, and it crashed the
// -race suite intermittently because Add sends outside the lock.
//
// Rather than close here, the channel is left open and only unregistered. A sender
// that snapshotted the subscriber list before the delete drops the line into the
// buffered channel and moves on; nobody reads it and it is collected with the
// channel. The buffer is 256 lines, so a burst between snapshot and delete cannot
// block Add either -- every send is inside a select with a default.
func (r *Ring) Subscribe() (<-chan Line, func()) {
	c := make(chan Line, 256)
	r.mu.Lock()
	r.subs[c] = struct{}{}
	r.mu.Unlock()
	var once sync.Once
	return c, func() {
		once.Do(func() {
			r.mu.Lock()
			delete(r.subs, c)
			r.mu.Unlock()
		})
	}
}

// rotatingWriter appends to a size-rotated file set.
type rotatingWriter struct {
	mu      sync.Mutex
	dir     string
	base    string
	maxSize int64
	maxKeep int
	f       *os.File
	size    int64
}

func newRotatingWriter(dir, base string, maxSizeMB, maxKeep int) (*rotatingWriter, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	w := &rotatingWriter{
		dir:     dir,
		base:    base,
		maxSize: int64(maxSizeMB) * 1024 * 1024,
		maxKeep: maxKeep,
	}
	if w.maxSize <= 0 {
		w.maxSize = 20 * 1024 * 1024
	}
	if w.maxKeep <= 0 {
		w.maxKeep = 5
	}
	if err := w.open(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotatingWriter) path() string {
	return filepath.Join(w.dir, w.base+"-"+time.Now().Format("20060102")+".log")
}

func (w *rotatingWriter) open() error {
	p := w.path()
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	w.f, w.size = f, st.Size()
	return nil
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f == nil {
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	if w.size+int64(len(p)) > w.maxSize {
		w.rotate()
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingWriter) rotate() {
	if w.f != nil {
		w.f.Close()
		w.f = nil
	}
	// Shift from the OLDEST slot downwards, then move the live file into .1.
	//
	// The loop used to run upwards (log -> .1 -> .2 -> ... -> .maxKeep), which moved
	// the SAME file all the way to the last slot in one rotation: each iteration
	// re-stat'ed the path it had just written, so the just-renamed file was picked up
	// again. The visible result was max_keep=5 keeping two files, both holding the
	// newest generation, with every older generation destroyed on the way.
	//
	// Descending order also means the oldest file is overwritten first, which is the
	// intended retention behaviour. The oldest is dropped explicitly rather than
	// relying on os.Rename to clobber it, because a rename failure on a file held open
	// by another program (an antivirus scanner, a tail) would otherwise leave the
	// whole set unsifted.
	_ = os.Remove(w.path() + fmt.Sprintf(".%d", w.maxKeep))
	for i := w.maxKeep - 1; i >= 1; i-- {
		src := w.path() + fmt.Sprintf(".%d", i)
		dst := w.path() + fmt.Sprintf(".%d", i+1)
		if _, err := os.Stat(src); err == nil {
			_ = os.Rename(src, dst)
		}
	}
	_ = os.Rename(w.path(), w.path()+".1")
	_ = w.open()
}

func (w *rotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.f != nil {
		return w.f.Close()
	}
	return nil
}

// Options configures the process logger.
type Options struct {
	Level     string
	Dir       string
	MaxSizeMB int
	MaxFiles  int
	RingLines int
	Console   bool
}

// Logger bundles slog with the panel ring buffer.
type Logger struct {
	*slog.Logger
	Ring *Ring
	file io.Closer

	// lvl is the mutable filter. logging.level was previously read once at
	// startup and never again, so editing it in the settings used to log "配置已热加载"
	// and changed nothing.
	lvl *slog.LevelVar
}

// SetLevel applies logging.level at runtime.
//
// Only the level is mutable: the file directory, rotation size and file count are
// bound to the open writer, so those genuinely need a restart. That distinction is
// reported to the caller rather than hidden.
func (l *Logger) SetLevel(name string) {
	if l.lvl != nil {
		l.lvl.Set(ParseLevel(name))
	}
}

// Level reports the active level, for the panel to display.
func (l *Logger) Level() slog.Level {
	if l.lvl != nil {
		return l.lvl.Level()
	}
	return slog.LevelInfo
}

func ParseLevel(s string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// New creates the logger. A failure to open the log file degrades to console-only.
func New(o Options) *Logger {
	ring := NewRing(o.RingLines)
	var writers []io.Writer
	var closer io.Closer
	if o.Console {
		writers = append(writers, os.Stdout)
	}
	if o.Dir != "" {
		if w, err := newRotatingWriter(o.Dir, "ipproxy", o.MaxSizeMB, o.MaxFiles); err == nil {
			writers = append(writers, w)
			closer = w
		} else if o.Console {
			fmt.Fprintf(os.Stderr, "警告: 无法打开日志文件目录 %s: %v（仅控制台输出）\n", o.Dir, err)
		}
	}
	var sink io.Writer = io.Discard
	if len(writers) > 0 {
		sink = io.MultiWriter(writers...)
	}
	lvl := &slog.LevelVar{}
	lvl.Set(ParseLevel(o.Level))
	handler := &ringHandler{
		next: slog.NewTextHandler(sink, &slog.HandlerOptions{Level: lvl}),
		ring: ring,
	}
	return &Logger{Logger: slog.New(handler), Ring: ring, file: closer, lvl: lvl}
}

func (l *Logger) Close() error {
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}

type ringHandler struct {
	next slog.Handler
	ring *Ring
	attr []slog.Attr
}

func (h *ringHandler) Enabled(c context.Context, l slog.Level) bool { return h.next.Enabled(c, l) }
func (h *ringHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return &ringHandler{next: h.next.WithAttrs(as), ring: h.ring, attr: append(append([]slog.Attr{}, h.attr...), as...)}
}
func (h *ringHandler) WithGroup(name string) slog.Handler {
	return &ringHandler{next: h.next.WithGroup(name), ring: h.ring, attr: h.attr}
}

func (h *ringHandler) Handle(c context.Context, r slog.Record) error {
	msg := r.Message
	var extra []string
	r.Attrs(func(a slog.Attr) bool {
		extra = append(extra, a.Key+"="+a.Value.String())
		return true
	})
	for _, a := range h.attr {
		extra = append(extra, a.Key+"="+a.Value.String())
	}
	if len(extra) > 0 {
		msg += " | " + strings.Join(extra, " ")
	}
	h.ring.Add(Line{TS: r.Time, Level: levelName(r.Level), Msg: msg})
	return h.next.Handle(c, r)
}

func levelName(l slog.Level) string {
	switch {
	case l >= slog.LevelError:
		return "error"
	case l >= slog.LevelWarn:
		return "warn"
	case l >= slog.LevelInfo:
		return "info"
	default:
		return "debug"
	}
}
