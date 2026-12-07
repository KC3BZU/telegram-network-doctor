"""Optional: watch other services' health files and send ONE Telegram message when one stays
unhealthy, and one more when it recovers. A recipient whose message failed gets it retried
(1, 2, 5, 10, then every 30 min, for up to 6 hours); nobody gets the same message twice. The
recovery message goes only to people who got the alert.

Useful for tools that fail quietly by design. HEALTH_WATCH lists name:path pairs, e.g.
`ratingguard:/watch/ratingguard/health.json`. A health file is JSON like
{"ok": true, "problems": [], "ts": 1767225600}; ts (Unix seconds) is optional, and when present
a file that stops updating for STALE_SECONDS counts as "not running".
"""
import json
import logging
import os
import time

log = logging.getLogger('network-doctor')
STALE_SECONDS = 900


def parse_watch(value):
    """'a:/x/health.json,b:/y.json' -> [('a', '/x/health.json'), ('b', '/y.json')]"""
    out = []
    for part in (value or '').split(','):
        part = part.strip()
        if not part:
            continue
        name, sep, path = part.partition(':')
        if not sep or not name.strip() or not path.strip():
            raise ValueError(f'HEALTH_WATCH entry {part!r} should look like name:/path/to/health.json')
        out.append((name.strip(), path.strip()))
    return out


def problems_of(path, seen, now=None):
    """None if healthy; else a list of problems. `seen` = the file existed before, so a
    missing file now is a problem rather than "not set up yet"."""
    now = now or time.time()
    try:
        with open(path) as f:
            h = json.load(f)
    except FileNotFoundError:
        return ['health file is missing'] if seen else None
    except ValueError:
        return ['health file is not valid JSON']
    ts = h.get('ts')
    if isinstance(ts, (int, float)) and now - ts > STALE_SECONDS:
        return [f'not running (no health update for {int((now - ts) // 60)} min)']
    if not h.get('ok'):
        return [str(p) for p in (h.get('problems') or ['unhealthy'])]
    return None


RETRY = [60, 120, 300, 600, 1800]   # seconds between tries for a recipient who missed a message
GIVE_UP = 6 * 3600                   # stop retrying a message this long after its first try


def _deliver(name, kind, inc, text, send, now):
    """Send inc's message to the recipients who still need it. inc is a delivery record:
    {"done": [ids], "todo": [ids] or None (= everyone), "tries": n, "first": ts, "next": ts}.
    send(text, ids) returns {id: True/False}; ids it leaves out are no longer recipients."""
    if inc['todo'] == [] or now < inc.get('next', 0):
        return
    if now - inc.setdefault('first', now) > GIVE_UP:
        log.warning('health watch %s: gave up delivering the %s message to %s', name, kind, inc['todo'] or 'everyone')
        inc['todo'] = []
        return
    try:
        res = send(text, inc['todo'])
    except Exception as e:   # nothing known to be delivered: retry the same people
        log.warning('health watch %s: %s message not sent: %s', name, kind, e)
        res = None
    if res is not None:
        inc['done'] = (inc['done'] or []) + [u for u, ok in res.items() if ok]
        inc['todo'] = [u for u, ok in res.items() if not ok]
    if inc['todo'] != []:
        inc['tries'] = inc.get('tries', 0) + 1
        inc['next'] = now + RETRY[min(inc['tries'], len(RETRY)) - 1]


def migrate(st):
    """0.2 state had only "alerted": the outage message went to an unknown set of people, so the
    recovery message goes to everyone (done None), as 0.2 would have done."""
    if st.get('alerted') and 'outage' not in st:
        st['outage'] = {'done': None, 'todo': []}
    return st


def step(name, path, st, alert_minutes, send, now=None):
    """One check of one watched file. st is this watch's saved state, updated in place.
    Delivery is tracked per incident ("outage", "recovery") and per recipient, so a missed
    message is retried for just the people who missed it."""
    now = now or time.time()
    migrate(st)
    problems = problems_of(path, st.get('seen'), now)
    if os.path.exists(path):
        st['seen'] = True
    if problems:
        if st.pop('recovery', None):
            log.info('health watch %s: unhealthy again; dropped the undelivered recovery message', name)
        st['bad_since'] = st.get('bad_since') or now
        mins = (now - st['bad_since']) / 60
        if 'outage' not in st and mins >= alert_minutes:
            st['outage'] = {'done': [], 'todo': None}
        if 'outage' in st:
            _deliver(name, 'outage', st['outage'],
                     f'⚠️ {name} has been unhealthy for over {int(mins)} minutes.\n\n'
                     + '\n'.join(f'• {p}' for p in problems)
                     + '\n\nI won\'t repeat this; I\'ll tell you when it recovers.', send, now)
    else:
        out = st.pop('outage', None)
        if out:
            if out['todo']:
                log.info('health watch %s: recovered; dropped the undelivered alert for %s', name, out['todo'])
            if out['done'] != []:   # recovery goes only to people who got the alert
                st['recovery'] = {'done': [], 'todo': out['done']}
        st['bad_since'] = None
        if 'recovery' in st:
            _deliver(name, 'recovery', st['recovery'], f'✅ {name} is healthy again.', send, now)
            if st['recovery']['todo'] == []:
                del st['recovery']
    st['alerted'] = 'outage' in st   # kept so a downgrade to 0.2 doesn't alert again
    return st


def pending(state):
    return any(k in st and st[k]['todo'] != [] for st in state.values() for k in ('outage', 'recovery'))


def run(watches, alert_minutes, send, state_path, interval=300):
    try:
        with open(state_path) as f:
            state = json.load(f)
    except (FileNotFoundError, ValueError):
        state = {}
    while True:
        for name, path in watches:
            try:
                step(name, path, state.setdefault(name, {}), alert_minutes, send)
            except Exception:
                log.exception('health watch %s failed', name)
        try:
            with open(state_path, 'w') as f:
                json.dump(state, f)
        except OSError as e:
            log.warning('could not save watch state: %s', e)
        time.sleep(min(interval, RETRY[0]) if pending(state) else interval)
