"""Optional: watch other services' health files and send ONE Telegram message when one stays
unhealthy, and one more when it recovers.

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


def step(name, path, st, alert_minutes, send, now=None):
    """One check of one watched file. st is this watch's saved state, updated in place."""
    now = now or time.time()
    problems = problems_of(path, st.get('seen'), now)
    if os.path.exists(path):
        st['seen'] = True
    if problems:
        st['bad_since'] = st.get('bad_since') or now
        mins = (now - st['bad_since']) / 60
        if not st.get('alerted') and mins >= alert_minutes:
            send(f'⚠️ {name} has been unhealthy for over {int(mins)} minutes.\n\n'
                 + '\n'.join(f'• {p}' for p in problems)
                 + '\n\nI won\'t repeat this; I\'ll tell you when it recovers.')
            st['alerted'] = True
    else:
        if st.get('alerted'):
            send(f'✅ {name} is healthy again.')
        st['bad_since'], st['alerted'] = None, False
    return st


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
        time.sleep(interval)
