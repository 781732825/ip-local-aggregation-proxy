package admin

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
)

// TestMutationNotifiesOtherTabs pins the cross-tab behaviour the notify field exists for.
//
// Without it, saving settings in one tab changed nothing visible in another until something
// unrelated caused a refresh. That is the failure mode where an operator has two tabs open,
// changes a value in one, and the other one stays wrong -- and the natural next action is to
// change it again in the stale tab, writing the old value back.
//
// The test drives the dispatcher with two sessions standing in for two tabs and asserts:
// the caller gets no echo (its own state is already updated from the reply), and the other
// tab receives the event on the right topic.
func TestMutationNotifiesOtherTabs(t *testing.T) {
	srv := newWiredServer(t)

	var callerRec, otherRec recorder
	caller := sessionFor(srv, &callerRec)
	other := sessionFor(srv, &otherRec)
	srv.registerSession(caller)
	srv.registerSession(other)
	t.Cleanup(func() {
		srv.unregisterSession(caller)
		srv.unregisterSession(other)
	})

	// settings.save must reach the other tab on the config topic.
	params, err := json.Marshal(map[string]any{
		"pool": map[string]any{"rotation": "per_client"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := caller.dispatch(context.Background(), "settings.save", params); err != nil {
		t.Fatalf("settings.save: %v", err)
	}

	if got := otherRec.topicsSeen(); len(got) == 0 {
		t.Fatal("the other tab received no event; a save in one tab is invisible to the rest, " +
			"so a stale tab can overwrite it with its own next save")
	}
	for _, topic := range otherRec.topicsSeen() {
		if topic != TopicConfig {
			t.Errorf("broadcast on topic %q, want %q", topic, TopicConfig)
		}
	}
	// The payload must be readable on its own: a listener decides what to do from this
	// document, and a bare "changed" is the minimum that permits that.
	for _, body := range otherRec.bodies(TopicConfig) {
		if body["changed"] != true {
			t.Errorf("config event payload = %v, want changed=true; a listener cannot tell "+
				"a real change from the handshake banner without it", body)
		}
		if _, ok := body["settings"]; !ok {
			t.Errorf("config event carries no settings: %v; a listener would need a "+
				"follow-up read to show what changed", body)
		}
	}

	if n := len(callerRec.topicsSeen()); n != 0 {
		t.Errorf("the saving tab received %d events of its own; it already applied the reply, "+
			"so an echo races with its state update", n)
	}
}

// TestReadsDoNotNotify is the other half: a read must not wake every tab.
//
// Broadcasting on a read would turn a harmless poll into a storm -- each tab's read notifying
// the others, which then refresh, which notifies again.
func TestReadsDoNotNotify(t *testing.T) {
	srv := newWiredServer(t)
	var readerRec, watcherRec recorder
	reader := sessionFor(srv, &readerRec)
	watcher := sessionFor(srv, &watcherRec)
	srv.registerSession(reader)
	srv.registerSession(watcher)
	t.Cleanup(func() {
		srv.unregisterSession(reader)
		srv.unregisterSession(watcher)
	})

	for _, method := range []string{"settings", "pool", "overview", "fixed.proxies", "rules"} {
		if _, err := reader.dispatch(context.Background(), method, nil); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
	}
	if got := watcherRec.topicsSeen(); len(got) != 0 {
		t.Fatalf("reads broadcast %v to other tabs; a poll would fan out into a storm", got)
	}
}

// TestEveryMutationDeclaresATopic keeps the table honest.
//
// notify is easy to forget on a new route and impossible to notice afterwards: the mutation
// works, the caller sees the result, and only a second tab would have shown the problem.
// Listing the expected set here means adding a mutation without a topic is a test failure
// rather than a question nobody asks.
func TestEveryMutationDeclaresATopic(t *testing.T) {
	srv := newWiredServer(t)

	want := map[string]string{
		"settings.save": TopicConfig,
		"sources.save":  TopicConfig,
		"pool.mode.set": TopicPool,
		"rules.add":     TopicDriver,
		"rules.pid.add": TopicDriver,
		"fixed.import":  TopicFixed,
		"fixed.action":  TopicFixed,
		// An import replaces the whole settings document, which is exactly the change
		// another open tab must hear about.
		"config.import": TopicConfig,
	}
	got := map[string]string{}
	for method, route := range rpcRoutes(srv) {
		if route.notify != "" {
			got[method] = route.notify
		}
	}
	for method, topic := range want {
		if got[method] != topic {
			t.Errorf("%s notifies %q, want %q", method, got[method], topic)
		}
	}
	for method := range got {
		if _, ok := want[method]; !ok {
			t.Errorf("%s notifies but is not in the expected set; add it here if intended", method)
		}
	}
}

// recorder collects the topics a session was sent, without a connection.
//
// sendEvent's subscription check still runs, so "this tab was told" and "this tab was not"
// are both exercised. Only the wire write is replaced.
type recorder struct {
	mu       sync.Mutex
	got      []string
	payloads []any
}

func (r *recorder) sink(topic string, data any) {
	r.mu.Lock()
	r.got = append(r.got, topic)
	r.payloads = append(r.payloads, data)
	r.mu.Unlock()
}

// bodies returns the payloads that arrived on one topic.
//
// The payload is checked, not just the topic, and the reason is a defect that shipped: the
// broadcast originally forwarded the handler's raw reply, so a settings.save event carried no
// "changed" field at all. The listener keyed off that field and did nothing, while every test
// here passed because they only asserted the topic. A listener has to be able to tell WHAT
// happened from the event alone.
func (r *recorder) bodies(topic string) []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]map[string]any, 0, len(r.got))
	for i, t := range r.got {
		if t != topic {
			continue
		}
		if m, ok := r.payloads[i].(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func (r *recorder) topicsSeen() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.got...)
}

// sessionFor builds a session that records instead of writing, subscribed to everything so
// the topic filter is not what the assertions are measuring.
func sessionFor(srv *Server, rec *recorder) *wsSession {
	return &wsSession{srv: srv, subscribed: map[string]bool{TopicAll: true}, sink: rec.sink}
}
