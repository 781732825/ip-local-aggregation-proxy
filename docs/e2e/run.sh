#!/usr/bin/env bash
# Reproduces docs/e2e-evidence.md against a throwaway data directory.
#
# Needs: bash, python3, curl, a built ipproxy.exe + hijacktest.exe.
# Does NOT touch real upstreams (local stand-ins only) and uninstalls the driver at exit.
#
#   ./docs/e2e/run.sh /path/to/ipproxy.exe /path/to/hijacktest.exe
set -uo pipefail

EXE_SRC=${1:?usage: run.sh <ipproxy.exe> <hijacktest.exe>}
HT_SRC=${2:?usage: run.sh <ipproxy.exe> <hijacktest.exe>}
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$HERE/evidence.log
WORK=$(mktemp -d)
ADMIN_PORT=59100
HTTP_PORT=58899
SOCKS_PORT=58898

# Local stand-ins. Fixed ports so the assertions can name them.
SRC_PORT=19977
UP_A=19978
UP_B=19979
FIXED_UP=19980

say() { printf '\n### %s\n' "$*" | tee -a "$OUT"; }
run() { "$@" 2>&1 | tee -a "$OUT"; }

cleanup() {
  say "cleanup"
  for pid in $(tasklist 2>/dev/null | grep -iE 'ipproxy|hijacktest' | awk '{print $2}'); do
    taskkill //F //PID "$pid" >/dev/null 2>&1
  done
  for pid in $(tasklist 2>/dev/null | grep -i python | awk '{print $2}'); do
    taskkill //F //PID "$pid" >/dev/null 2>&1
  done
  sleep 1
  sc stop ipproxy_nf >/dev/null 2>&1
  sleep 1
  sc delete ipproxy_nf >/dev/null 2>&1
  say "ipproxy_nf service count (want 0)"
  sc query ipproxy_nf 2>&1 | grep -c SERVICE_NAME | tee -a "$OUT"
  say "residual processes (want 0)"
  tasklist 2>/dev/null | grep -ciE 'ipproxy|hijacktest' | tee -a "$OUT"
  say "network (want the real IP, not a proxy)"
  curl -s -m 8 http://httpbin.org/ip | tee -a "$OUT"
  rm -rf "$WORK"
}
trap cleanup EXIT

: >"$OUT"
cp "$EXE_SRC" "$WORK/ipproxy.exe"
cp "$HT_SRC" "$WORK/hijacktest.exe"
cd "$WORK" || exit 1

# --- local upstreams -------------------------------------------------------
cat >src.py <<'PY'
import http.server, json, sys
port, addrs = int(sys.argv[1]), sys.argv[2:]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = json.dumps(addrs).encode()
        self.send_response(200); self.send_header('Content-Length', str(len(b)))
        self.end_headers(); self.wfile.write(b)
    def log_message(self, *a): pass
http.server.HTTPServer(('127.0.0.1', port), H).serve_forever()
PY
cat >up.py <<'PY'
import socket, threading, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', int(sys.argv[1]))); s.listen(50)
def h(c):
    try:
        f = c.makefile('rb'); f.readline()
        while True:
            x = f.readline()
            if x in (b'\r\n', b'\n', b''): break
        c.sendall(b'HTTP/1.1 200 Connection Established\r\n\r\n')
        while True:
            d = c.recv(8192)
            if not d: break
            c.sendall(d)
    except Exception: pass
while True:
    c, _ = s.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()
PY
python3 src.py $SRC_PORT 127.0.0.1:$UP_A 127.0.0.1:$UP_B >/dev/null 2>&1 &
for p in $UP_A $UP_B $FIXED_UP; do python3 up.py $p >/dev/null 2>&1 & done
sleep 2

B="http://127.0.0.1:$ADMIN_PORT"
api() { curl -s -m 10 -b c.txt "$@"; }

# --- 1. bootstrap -> panel ------------------------------------------------
say "1. bootstrap -> panel"
(./ipproxy.exe --dev >run.log 2>&1 &)
sleep 6
curl -s -m 8 -X POST http://127.0.0.1:9000/api/setup/apply -H 'Content-Type: application/json' \
  -d "{\"http_listen\":\"127.0.0.1:$HTTP_PORT\",\"socks5_listen\":\"127.0.0.1:$SOCKS_PORT\",\"admin_listen\":\"127.0.0.1:$ADMIN_PORT\",\"password\":\"auditpass123\"}" \
  -o /dev/null -w 'SETUP=%{http_code}\n' | tee -a "$OUT"
sleep 3
curl -s -m 3 -c c.txt -X POST "$B/api/auth/login" -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"auditpass123"}' -o /dev/null -w 'LOGIN=%{http_code}\n' | tee -a "$OUT"
python3 - <<PY | tee -a "$OUT"
import socket
for p, label in ((9000, 'bootstrap'), ($ADMIN_PORT, 'panel')):
    s = socket.socket(); s.settimeout(1)
    try: s.connect(('127.0.0.1', p)); print(f'{p}({label}) open = True')
    except Exception: print(f'{p}({label}) open = False')
    finally: s.close()
PY

# --- 2. auth --------------------------------------------------------------
say "2. auth"
curl -s -m 3 -o /dev/null -w 'no-cookie GET /api/pool = %{http_code}\n' "$B/api/pool" | tee -a "$OUT"
A=$(curl -s -m 3 -X POST "$B/api/auth/login" -H 'Content-Type: application/json' -d '{"username":"admin","password":"WRONG"}' | python3 -c 'import sys,json;print(json.load(sys.stdin).get("err",""))')
B2=$(curl -s -m 3 -X POST "$B/api/auth/login" -H 'Content-Type: application/json' -d '{"username":"nosuch","password":"auditpass123"}' | python3 -c 'import sys,json;print(json.load(sys.stdin).get("err",""))')
{ echo "wrong-pass err = $A"; echo "wrong-user err = $B2"
  [ "$A" = "$B2" ] && echo "SAME_MESSAGE = yes" || echo "SAME_MESSAGE = NO"; } | tee -a "$OUT"

# --- 3. import formats ----------------------------------------------------
say "3. import formats"
python3 - >body.json <<'PY'
import json
text = """http://user:pass@10.1.1.1:8080
socks5://u2:p2@10.1.1.2:1080
10.1.1.3:3128
http://10.1.1.8:8080    # state=disabled
"""
print(json.dumps({"text": text, "default_scheme": "http", "commit": False}))
PY
api -X POST "$B/api/fixed/import" -H 'Content-Type: application/json' --data-binary @body.json >r1.json
for pair in "addr,user,pass|10.2.2.1:8080,u1,p1" "地址,端口,用户名,密码|10.3.3.1,8080,u,p"; do
  hdr=${pair%%|*}; row=${pair##*|}
  python3 -c "
import json,sys
print(json.dumps({'text':sys.argv[1]+'\n'+sys.argv[2]+'\n','default_scheme':'http','commit':False}))" "$hdr" "$row" >b.json
  api -X POST "$B/api/fixed/import" -H 'Content-Type: application/json' --data-binary @b.json >r2.json
  python3 -c "
import json;d=json.load(open('r2.json',encoding='utf-8'))
print('$hdr parsed=%s errors=%s'%(d['parsed'], d['errors'] or 'none'))" | tee -a "$OUT"
done
python3 -c "
import json;d=json.load(open('r1.json',encoding='utf-8'))
print('line-formats parsed=%s errors=%s'%(d['parsed'], d['errors'] or 'none'))" | tee -a "$OUT"

# --- 4. pool modes --------------------------------------------------------
say "4. pool modes"
api -X PUT "$B/api/sources" -H 'Content-Type: application/json' \
  -d "{\"sources\":[{\"name\":\"g\",\"type\":\"generic\",\"url\":\"http://127.0.0.1:$SRC_PORT/get?num={num}\",\"scheme\":\"http\",\"enabled\":true,\"parse\":{\"kind\":\"json\",\"json\":{\"list\":\"\"}}}]}" -o /dev/null
api -X POST "$B/api/fixed/import" -H 'Content-Type: application/json' \
  -d "{\"text\":\"http://127.0.0.1:$FIXED_UP\",\"default_scheme\":\"http\",\"commit\":true}" -o /dev/null
sleep 5
for m in fixed_first dynamic_first fixed_only dynamic_only; do
  api -X POST "$B/api/pool/mode" -H 'Content-Type: application/json' -d "{\"mode\":\"$m\"}" -o /dev/null
  sleep 1
  api "$B/api/pool" >b.json
  timeout 12 curl -s -m 10 -x "http://127.0.0.1:$HTTP_PORT" http://example.com -o /dev/null 2>&1
  sleep 1
  api "$B/api/pool" >a.json
  python3 -c "
import json
b={e['addr']:e['attempts'] for e in json.load(open('b.json'))['entries']}
a={e['addr']:(e['kind'],e['attempts']) for e in json.load(open('a.json'))['entries']}
new=sorted({v[0] for k,v in a.items() if v[1]>b.get(k,0)})
print('%-14s new_kinds=%s'%('$m', new if new else 'NONE'))" | tee -a "$OUT"
done

# --- 5. removal modes -----------------------------------------------------
say "5. removal modes"
api -X PUT "$B/api/settings" -H 'Content-Type: application/json' -d '{"fixed":{"removal_mode":"soft"},"check":{"fail_threshold":1}}' -o /dev/null
api -X POST "$B/api/fixed/import" -H 'Content-Type: application/json' -d '{"text":"http://127.0.0.1:9","default_scheme":"http","commit":true}' -o /dev/null
api -X POST "$B/api/fixed/check" -H 'Content-Type: application/json' -d '{"depth":"tcp"}' -o /dev/null
sleep 6
api "$B/api/fixed/proxies?state=all" | python3 -c "
import sys,json;print('SOFT:',[(p['key'],p['state'],p['fails_consecutive']) for p in json.load(sys.stdin)['proxies'] if p['key'].endswith(':9')])" | tee -a "$OUT"
api -X POST "$B/api/fixed/action" -H 'Content-Type: application/json' -d '{"action":"enable","keys":["http://127.0.0.1:9"]}' -o /dev/null
api -X PUT "$B/api/settings" -H 'Content-Type: application/json' -d '{"fixed":{"removal_mode":"recycle"}}' -o /dev/null
api -X POST "$B/api/fixed/check" -H 'Content-Type: application/json' -d '{"depth":"tcp"}' -o /dev/null
sleep 6
api "$B/api/fixed/proxies?state=removed" | python3 -c "
import sys,json;print('RECYCLE:',[p['key'] for p in json.load(sys.stdin)['proxies']])" | tee -a "$OUT"
api -X POST "$B/api/fixed/action" -H 'Content-Type: application/json' -d '{"action":"restore","keys":["http://127.0.0.1:9"]}' -o /dev/null
api -X PUT "$B/api/settings" -H 'Content-Type: application/json' -d '{"fixed":{"removal_mode":"hard"}}' -o /dev/null
api -X POST "$B/api/fixed/check" -H 'Content-Type: application/json' -d '{"depth":"tcp"}' -o /dev/null
sleep 6
api "$B/api/fixed/proxies?state=all" | python3 -c "
import sys,json;print('HARD remaining:',[p['key'] for p in json.load(sys.stdin)['proxies']])" | tee -a "$OUT"
{ echo -n "file lines for :9 = "; grep -c '127.0.0.1:9$' fixed_proxies.txt || echo 0; } | tee -a "$OUT"

# --- 6. fixed_only empty pool (the criticised claim) ----------------------
say "6. fixed_only empty pool"
api -X POST "$B/api/pool/mode" -H 'Content-Type: application/json' -d '{"mode":"fixed_only"}' -o /dev/null
api -X POST "$B/api/fixed/action" -H 'Content-Type: application/json' \
  -d "{\"action\":\"delete\",\"keys\":[\"http://127.0.0.1:$FIXED_UP\"]}" -o /dev/null
sleep 2
api "$B/api/pool" | python3 -c "
import sys,json;d=json.load(sys.stdin)
print('entries=%d usable=%d skip=%r'%(len(d['entries']),d['refill']['usable'],d['refill']['skip_reason']))" | tee -a "$OUT"
timeout 15 curl -s -m 12 -x "http://127.0.0.1:$HTTP_PORT" -o /dev/null -D - http://example.com 2>&1 \
  | grep -iE '^HTTP/|x-ipproxy-error' | tee -a "$OUT"
python3 - <<PY | tee -a "$OUT"
import socket
s = socket.create_connection(('127.0.0.1', $SOCKS_PORT), timeout=10)
s.sendall(b'\x05\x01\x00'); s.recv(2)
s.sendall(b'\x05\x01\x00\x03\x0bexample.com\x00\x50')
r = s.recv(10); print('SOCKS5 REP=0x%02x' % r[1]); s.close()
PY

# --- 7. SSE ---------------------------------------------------------------
say "7. SSE survives past the old 60s cutoff + resumes incrementally"
python3 - <<PY | tee -a "$OUT"
import socket, time, re
tok = None
for line in open('c.txt'):
    parts = line.split('\t')
    # strip() is load-bearing. split('	') keeps the jar line's trailing newline, and
    # f-stringing that into "Cookie: {tok}" puts a newline in the request head, which
    # swallows the header that follows it -- so Last-Event-ID never arrived, every
    # resume looked like a fresh connection, and this section reported a false failure
    # on a working feature.
    if len(parts) >= 7: tok = (parts[5] + '=' + parts[6]).strip()

def open_stream(last_id=None, secs=2.0):
    s = socket.create_connection(('127.0.0.1', $ADMIN_PORT), timeout=10)
    h = f"GET /api/logs/stream HTTP/1.1\r\nHost: x\r\nCookie: {tok}\r\n"
    if last_id is not None: h += f"Last-Event-ID: {last_id}\r\n"
    s.sendall((h + "\r\n").encode()); s.settimeout(secs)
    start = time.time(); buf = b''
    try:
        while time.time() - start < secs:
            d = s.recv(4096)
            if not d: break
            buf += d
    except socket.timeout: pass
    s.close()
    return [int(m) for m in re.findall(rb'^id: (\d+)$', buf, re.M)]

first = open_stream()
print('fresh connect -> ids', first)
if first:
    last = first[-1]
    print('resume after %d -> ids %s' % (last, open_stream(last_id=str(last))))
    print('REPLAYED_OLD_IDS=%s (want empty)' % [i for i in open_stream(last_id=str(last)) if i <= last])
PY

# --- 8. single instance ---------------------------------------------------
say "8. single instance lock"
./ipproxy.exe --dev 2>&1 | head -2 | tee -a "$OUT"

# --- 9. name-based hijack + --dev protects node.exe ------------------------
# The auditor's first objection was that this section was documented in
# docs/e2e-evidence.md but never existed in the script: hijacktest.exe appeared only
# in cleanup, never as a target.
say "9. name hijack, node.exe protected by --dev"
api -X POST "$B/api/hijack/rules" -H 'Content-Type: application/json' \
  -d '{"kind":"name","pattern":"hijacktest.exe","action":"include"}' -o /dev/null -w 'rule_hijacktest=%{http_code}\n' | tee -a "$OUT"
api -X POST "$B/api/hijack/rules" -H 'Content-Type: application/json' \
  -d '{"kind":"name","pattern":"node.exe","action":"include"}' -o /dev/null -w 'rule_node=%{http_code}\n' | tee -a "$OUT"

# transparent.enabled is restart-only and defaults to false ("opting in per process is
# the only safe default"). Without enabling it the driver never starts, the state stays
# "stopped", and this whole section silently proves nothing -- which is exactly what the
# first run of this script did.
api -X PUT "$B/api/settings" -H 'Content-Type: application/json' \
  -d '{"transparent":{"enabled":true}}' | python3 -c "
import sys,json
d=json.load(sys.stdin)
print('enable hijack: ok=%s need_restart=%r' % (d.get('ok'), d.get('need_restart')))
" | tee -a "$OUT"

# Restart with the driver on so the include rules are live.
for pid in $(tasklist 2>/dev/null | grep -i ipproxy | awk '{print $2}'); do
  taskkill //F //PID "$pid" >/dev/null 2>&1
done
sleep 2
sc stop ipproxy_nf >/dev/null 2>&1
sc delete ipproxy_nf >/dev/null 2>&1
(./ipproxy.exe --dev >run2.log 2>&1 &)
sleep 8
curl -s -m 3 -c c.txt -X POST "$B/api/auth/login" -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"auditpass123"}' -o /dev/null
# Fail loudly instead of reporting a pass from a stopped driver.
DRV=$(api "$B/api/driver/status" | python3 -c "import sys,json;print(json.load(sys.stdin).get('state',''))")
echo "driver state=$DRV (want running)" | tee -a "$OUT"
if [ "$DRV" != "running" ]; then
  echo "!! driver did not start, this section proves nothing" | tee -a "$OUT"
  grep -iE '透明劫持|netfilter|启动失败' run2.log | tail -3 | tee -a "$OUT"
fi
api "$B/api/driver/status" | python3 -c "
import sys,json
d=json.load(sys.stdin)
exc=d.get('effective_exclude_names') or []
print('state=%s dev_mode=%s' % (d.get('state'), d.get('dev_mode')))
print('node.exe in effective exclude:', 'node.exe' in exc)
print('hijacked (at rest):', [(p.get('name'), p.get('pid')) for p in (d.get('processes') or [])])
" | tee -a "$OUT"

# The decisive check: this session's own network must survive, because this process
# tree is node.exe and it is excluded. If the exclusion regressed, the model
# connection dies here -- which is the 2026-10 outage that produced the rule.
{ echo -n 'this session (node) -> '; curl -s -m 8 http://httpbin.org/ip | tr -d '\n '; echo; } | tee -a "$OUT"
# hijacktest runs in the background so its existence can be sampled while it is
# connected. Asking for the process list immediately after the run returns "at rest",
# which is what the first version of this section printed -- an empty list that looked
# like the driver was not hijacking anything.
(./hijacktest.exe -n 8 -interval 1s >ht9.log 2>&1 &)
sleep 3
api "$B/api/driver/status" | python3 -c "
import sys,json
d=json.load(sys.stdin)
ps=[(p.get('name'), p.get('pid')) for p in (d.get('processes') or [])]
print('hijacked (live):', ps)
print('node.exe present:', any((n or '').lower()=='node.exe' for n,_ in ps), '(want False)')
print('hijacktest present:', any((n or '').lower().startswith('hijacktest') for n,_ in ps), '(want True)')
" | tee -a "$OUT"
{ echo -n 'hijacktest.exe -> '; timeout 25 bash -c 'sleep 8; grep -E "^\[[12]\]" ht9.log | head -2'; } | tee -a "$OUT"
# Kill only hijacktest, never bare `wait`. A plain `wait` here waits for every
# background child of the script -- including the ipproxy.exe started a few lines up --
# so the run blocked forever and the outer timeout killed it at section 9. It also left
# the process around for section 10 to pick up as its "new" target.
for pid in $(tasklist 2>/dev/null | grep -i hijacktest | awk '{print $2}'); do
  taskkill //F //PID "$pid" >/dev/null 2>&1
done
sleep 1

# --- 10. PID hijack, and it must not survive a restart --------------------
say "10. PID hijack (transient) and restart invalidation"
# Remove the name include for hijacktest FIRST, so the control below is not still being
# hijacked by the rule section 9 added. Doing it the other way round made the control
# fail too, and a failing control silently destroys the whole before/after comparison.
for id in $(api "$B/api/hijack/rules" | python3 -c "
import sys,json
d=json.load(sys.stdin)
print(' '.join(str(r['id']) for r in d['rules']
               if r['action']=='include' and r['pattern']=='hijacktest.exe'))"); do
  api -X DELETE "$B/api/hijack/rules?id=$id" -o /dev/null
done

# A before/after pair on the same process. "Failed" alone proves nothing: with the
# driver on and an empty dynamic pool, any hijacked process fails, and a process that
# was never hijacked succeeds -- so a plain failure reading cannot tell the two apart.
# One attempt with no PID rule establishes the control.
{ echo -n 'control (no PID rule, name rule removed) -> '; timeout 15 ./hijacktest.exe -n 1 2>&1 | grep -E '^\[1\]' | head -1; } | tee -a "$OUT"
(./hijacktest.exe -n 6 -interval 1s >ht.log 2>&1 &)
sleep 1
HPID=$(tasklist 2>/dev/null | grep -i hijacktest | awk '{print $2}' | head -1)
echo "target pid=$HPID" | tee -a "$OUT"
api -X POST "$B/api/hijack/rules/pid" -H 'Content-Type: application/json' \
  -d "{\"pid\":$HPID,\"action\":\"include\"}" | head -c 120 | tee -a "$OUT"
echo | tee -a "$OUT"
sleep 7
api "$B/api/hijack/rules" | python3 -c "
import sys,json
d=json.load(sys.stdin)
print('pid_rules:', d.get('pid_rules'))
print('name include:', [r['pattern'] for r in d['rules'] if r['action']=='include'])
" | tee -a "$OUT"
grep -E '^\[' ht.log | head -4 | tee -a "$OUT"

# Restart: PID rules live in memory only, name rules are persisted.
for pid in $(tasklist 2>/dev/null | grep -iE 'ipproxy|hijacktest' | awk '{print $2}'); do
  taskkill //F //PID "$pid" >/dev/null 2>&1
done
sleep 2
sc stop ipproxy_nf >/dev/null 2>&1
sc delete ipproxy_nf >/dev/null 2>&1
(./ipproxy.exe --dev >run3.log 2>&1 &)
sleep 7
curl -s -m 3 -c c.txt -X POST "$B/api/auth/login" -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"auditpass123"}' -o /dev/null
api "$B/api/hijack/rules" | python3 -c "
import sys,json
d=json.load(sys.stdin)
pr=d.get('pid_rules')
print('AFTER RESTART pid_rules:', pr, '(want empty/None)')
print('AFTER RESTART name include:', [r['pattern'] for r in d['rules'] if r['action']=='include'],
      '(node.exe persisted)')
" | tee -a "$OUT"

# --- 11. sources hot reload ----------------------------------------------
say "11. extraction sources apply without a restart"
# The previous section left the pool in fixed_only, and fixed_only deliberately never
# refills the dynamic pool: shouldRefill() returns false there so a fixed-only setup
# cannot spend money on extraction. Section 6 (fixed_only empty pool) needs that mode,
# section 11 needs the opposite -- so switch back, or this section measures nothing.
api -X POST "$B/api/pool/mode" -H 'Content-Type: application/json' \
  -d '{"mode":"dynamic_first"}' | python3 -c "
import sys,json
d=json.load(sys.stdin)
print('pool mode ->', d.get('mode'), 'ok=%s' % d.get('ok'))
" | tee -a "$OUT"
api -X PUT "$B/api/sources" -H 'Content-Type: application/json' \
  -d "{\"sources\":[{\"name\":\"hot\",\"type\":\"generic\",\"url\":\"http://127.0.0.1:$SRC_PORT/get?num={num}\",\"scheme\":\"http\",\"enabled\":true,\"parse\":{\"kind\":\"json\",\"json\":{\"list\":\"\"}}}]}" \
  | python3 -c "
import sys,json
d=json.load(sys.stdin)
print('PUT /api/sources ok=%s need_restart=%r' % (d.get('ok'), d.get('need_restart')))
" | tee -a "$OUT"
# Wait for the background refill rather than a fixed nap. The pool refills on its own
# schedule; 4s was long enough on an idle machine and not long enough after a restart,
# so this section reported an empty list while the feature worked.
for _ in $(seq 1 20); do
  n=$(api "$B/api/pool" | python3 -c "
import sys,json
print(len([e for e in json.load(sys.stdin)['entries'] if e['kind']=='dynamic']))" 2>/dev/null || echo 0)
  [ "$n" != "0" ] && break
  sleep 1
done
api "$B/api/pool" | python3 -c "
import sys,json
d=json.load(sys.stdin)
dyn=[e['addr'] for e in d['entries'] if e['kind']=='dynamic']
print('dynamic entries:', dyn)
if not dyn:
    print('!! no dynamic entry appeared; either the source is unreachable or the hot',
          'reload did not take effect')
" | tee -a "$OUT"

# --- 12. theme survives a reload (headless Edge + CDP) -------------------
# The previous evidence file claimed this could not be tested because "no browser is
# available". That was wrong: Edge is installed, and saying so hid the blank-panel
# bug. This section is the replacement.
say "12. theme persists across a reload (headless Edge)"
EDGE="/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"
if [ ! -f "$EDGE" ]; then
  echo "Edge not found at $EDGE -- skipping (theme claims stay unverified)" | tee -a "$OUT"
else
  PROF_WIN="C:\Users\Administrator\AppData\Local\Temp\e2eThemeProf"
  rm -rf "C:/Users/Administrator/AppData/Local/Temp/e2eThemeProf" 2>/dev/null
  "$EDGE" --headless=new --disable-gpu --no-sandbox --user-data-dir="$PROF_WIN" \
    --no-first-run --remote-debugging-port=9377 about:blank >/dev/null 2>&1 &
  sleep 5
  python3 - "$ADMIN_PORT" <<'PY' | tee -a "$OUT"
import sys, time, json, base64, os, struct, socket, urllib.request
port = int(sys.argv[1])

tabs = json.load(urllib.request.urlopen('http://127.0.0.1:9377/json'))
url = [t for t in tabs if t['type'] == 'page'][0]['webSocketDebuggerUrl']
host, pt = url.split('/')[2].split(':')
s = socket.create_connection((host, int(pt)), timeout=20); s.settimeout(20)
key = base64.b64encode(os.urandom(16)).decode()
path = url.split(str(pt), 1)[1]
s.sendall((f"GET {path} HTTP/1.1\r\nHost: {host}:{pt}\r\nUpgrade: websocket\r\n"
           f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
           f"Sec-WebSocket-Version: 13\r\n\r\n").encode())
buf = b''
while b'\r\n\r\n' not in buf: buf += s.recv(1)

def exact(n):
    d = b''
    while len(d) < n:
        c = s.recv(n - len(d))
        if not c: raise EOFError
        d += c
    return d

def send(o):
    p = json.dumps(o).encode(); m = os.urandom(4); n = len(p)
    if n < 126: h = bytes([0x81, n | 0x80])
    elif n < 65536: h = bytes([0x81, 0xFE]) + struct.pack('>H', n)
    else: h = bytes([0x81, 0xFF]) + struct.pack('>Q', n)
    s.sendall(h + m + bytes(c ^ m[i % 4] for i, c in enumerate(p)))

def recv():
    h = exact(2); n = h[1] & 0x7f
    if n == 126: n = struct.unpack('>H', exact(2))[0]
    elif n == 127: n = struct.unpack('>Q', exact(8))[0]
    return json.loads(exact(n))

def call(i, method, params=None):
    msg = {"id": i, "method": method}
    if params: msg["params"] = params
    send(msg)
    for _ in range(60):
        r = recv()
        if r.get('id') == i: return r
    raise RuntimeError('no response: ' + method)

site = f'http://127.0.0.1:{port}/'
call(1, "Page.enable")
call(2, "Page.navigate", {"url": site})
time.sleep(4)
call(3, "Runtime.evaluate", {"expression":
     "localStorage.setItem('ipproxy.theme','dark-navy');"
     "localStorage.setItem('ipproxy.density','compact');"
     "localStorage.setItem('ipproxy.accent','#e11d48');'set'", "returnByValue": True})
call(4, "Page.navigate", {"url": site})
time.sleep(5)
r = call(5, "Runtime.evaluate", {"expression":
    "JSON.stringify({theme:document.documentElement.getAttribute('data-theme'),"
    "density:document.documentElement.getAttribute('data-density'),"
    "primary:getComputedStyle(document.documentElement).getPropertyValue('--primary').trim(),"
    "inputs:document.querySelectorAll('input').length})", "returnByValue": True})
print('AFTER RELOAD:', r['result']['result']['value'])
s.close()
PY
  for pid in $(tasklist 2>/dev/null | grep -i msedge | awk '{print $2}'); do
    taskkill //F //PID "$pid" >/dev/null 2>&1
  done
fi

# --- 13. end state -------------------------------------------------------
# Runs before the EXIT trap so the report reflects the state the script leaves behind.
say "13. end state"
for pid in $(tasklist 2>/dev/null | grep -iE 'ipproxy|hijacktest' | awk '{print $2}'); do
  taskkill //F //PID "$pid" >/dev/null 2>&1
done
sleep 2
sc stop ipproxy_nf >/dev/null 2>&1
sleep 1
sc delete ipproxy_nf >/dev/null 2>&1
{ echo -n 'ipproxy_nf service count (want 0): '; sc query ipproxy_nf 2>&1 | grep -c SERVICE_NAME; } | tee -a "$OUT"
{ echo -n 'residual ipproxy/hijacktest (want 0): '; tasklist 2>/dev/null | grep -ciE 'ipproxy|hijacktest'; } | tee -a "$OUT"
{ echo -n 'network (want the real IP): '; curl -s -m 8 http://httpbin.org/ip | tr -d '\n '; echo; } | tee -a "$OUT"
