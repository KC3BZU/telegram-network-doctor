"""Optional read-only health checks for your self-hosted services, containers and host.

- service_status: the services listed in SERVICES_FILE (YAML). Each can be checked directly
  (`url`: is the app itself up?) and through your reverse proxy (`proxy_url`: does the
  address people use answer, with a valid certificate?). Only the URLs in the file are ever
  fetched; the model can't make the bot fetch arbitrary LAN addresses.
- container_status: what the optional status helper container last wrote to STATUS_DIR. That
  helper is the only part with Docker access; it runs a fixed `docker ps` / `docker inspect`
  loop with no network, so the bot itself never touches the Docker socket.
- host_health: load, memory and uptime from /proc (inside a container this shows the host's
  numbers).

Example SERVICES_FILE:

    proxy_ip: 192.0.2.10          # optional: connect here for every proxy_url (SNI is kept)
    services:
      - name: jellyfin
        what: Jellyfin media server
        url: http://192.0.2.20:8096/health
        proxy_url: https://jellyfin.example.com/health
        containers: [jellyfin]
"""
import json
import os
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import yaml

SERVICES_FILE = os.environ.get('SERVICES_FILE', '/config/services.yaml')
STATUS_DIR = os.environ.get('STATUS_DIR', '/status')


class ConfigError(Exception):
    pass


def load_services(path=None):
    """Parse SERVICES_FILE. Returns None when the file doesn't exist (feature off)."""
    path = path or SERVICES_FILE
    if not os.path.isfile(path):
        return None
    with open(path) as f:
        doc = yaml.safe_load(f) or {}
    if isinstance(doc, list):
        doc = {'services': doc}
    out = {'proxy_ip': (doc.get('proxy_ip') or '').strip() or None, 'services': {}}
    for i, s in enumerate(doc.get('services') or []):
        if not isinstance(s, dict) or not s.get('name'):
            raise ConfigError(f'{path}: service #{i + 1} needs a name')
        name = str(s['name']).strip().lower()
        for key in ('url', 'proxy_url'):
            v = s.get(key)
            if v and urllib.parse.urlsplit(v).scheme not in ('http', 'https'):
                raise ConfigError(f'{path}: {name}.{key} must be an http(s) URL')
        if not (s.get('url') or s.get('proxy_url') or s.get('containers')):
            raise ConfigError(f'{path}: {name} needs url, proxy_url or containers')
        out['services'][name] = {
            'what': str(s.get('what') or name), 'url': s.get('url'), 'proxy_url': s.get('proxy_url'),
            'proxy_ip': s.get('proxy_ip') or out['proxy_ip'],
            'verify_tls': s.get('verify_tls', True) is not False,
            'containers': [str(c) for c in (s.get('containers') or [])]}
    return out


_catalog = None


def catalog():
    global _catalog
    if _catalog is None:
        _catalog = load_services() or {'proxy_ip': None, 'services': {}}
    return _catalog


def services_enabled():
    return bool(catalog()['services'])


def containers_enabled():
    """The helper's shared volume is mounted (it may still be writing its first snapshot)."""
    return os.path.isdir(STATUS_DIR)


def _ctx(verify):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _verdict(code):
    """Healthy = the app answered without a server error. Auth (401/403) and other 4xx count
    as healthy: the app is up and only wants a login. 5xx = reachable but failing."""
    if code >= 500:
        return {'up': False, 'reachable': True, 'meaning': 'server error: the app answers but is failing'}
    return {'up': True, 'reachable': True, 'meaning': 'the app answers'}


def _direct(url, verify=True):
    t0 = time.monotonic()
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'telegram-network-doctor'})
        with urllib.request.urlopen(req, timeout=6, context=_ctx(verify) if url.startswith('https') else None) as r:
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code  # the app answered; _verdict decides whether that is healthy
    except (urllib.error.URLError, OSError) as e:
        return {'up': False, 'reachable': False, 'error': str(getattr(e, 'reason', e))[:120]}
    return {**_verdict(code), 'http': code, 'ms': round((time.monotonic() - t0) * 1000)}


def check_url(url, connect_ip=None, verify=True):
    """GET url and read only the status line. With connect_ip, connect there instead of
    the host's DNS address (keeping Host and SNI), e.g. to reach a reverse proxy directly.
    Redirects are not followed: a redirect to a login page still proves the proxy answers."""
    u = urllib.parse.urlsplit(url)
    host = u.hostname
    port = u.port or (443 if u.scheme == 'https' else 80)
    path = (u.path or '/') + (('?' + u.query) if u.query else '')
    out = {'url': url}
    t0 = time.monotonic()
    try:
        raw = socket.create_connection((connect_ip or host, port), timeout=6)
    except OSError as e:
        return {**out, 'up': False, 'error': f'not reachable: {e}'}
    s = raw
    try:
        if u.scheme == 'https':
            try:
                s = _ctx(verify).wrap_socket(raw, server_hostname=host)
            except ssl.SSLCertVerificationError as e:
                return {**out, 'up': False, 'error': f'certificate problem: {e.verify_message}'}
        s.settimeout(10)
        s.sendall(f'GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: telegram-network-doctor\r\n'
                  'Accept: */*\r\nConnection: close\r\n\r\n'.encode())
        head = s.recv(4096).split(b'\r\n', 1)[0].decode('latin-1')
    except OSError as e:
        return {**out, 'up': False, 'error': f'no response: {e}'}
    finally:
        s.close()
    try:
        code = int(head.split()[1])
    except (IndexError, ValueError):
        return {**out, 'up': False, 'error': f'odd response {head[:60]!r}'}
    out.update(http=code, ms=round((time.monotonic() - t0) * 1000))
    out.update(_verdict(code))
    if code in (502, 503, 504):
        out.update(meaning='the proxy answers but the app behind it does not')
    elif code in (301, 302, 303, 307, 308):
        out.update(meaning='answers (a redirect, often to a login page)')
    return out


def _check(name):
    s = catalog()['services'][name]
    r = {'service': name, 'what': s['what']}
    if s['url']:
        r['direct'] = _direct(s['url'], s['verify_tls'])
    if s['proxy_url']:
        r['through_proxy'] = check_url(s['proxy_url'], s['proxy_ip'], s['verify_tls'])
    cs = containers_by_name()
    if s['containers'] and cs is not None:
        r['containers'] = [_short(cs.get(c)) or {'name': c, 'state': 'not found'} for c in s['containers']]
    return r


def service_status(service=None):
    services = catalog()['services']
    names = list(services)
    if service:
        key = str(service).strip().lower()
        names = [n for n in services if key in n or key in services[n]['what'].lower()]
        if not names:
            return {'error': f'unknown service {service!r}', 'known': list(services)}
    with ThreadPoolExecutor(12) as pool:
        results = list(pool.map(_check, names))
    out = {'checked_at': time.strftime('%H:%M:%S'), 'host': host_health(), 'services': results}
    out.update(diagnose(results))
    return out


def diagnose(results):
    """A reverse proxy that accepts connections but never answers, while the apps answer
    directly, breaks every proxied site at once. Worth naming outright."""
    hung = [r['service'] for r in results
            if 'no response' in str((r.get('through_proxy') or {}).get('error', ''))]
    apps_ok = [r['service'] for r in results if (r.get('direct') or {}).get('up')]
    if len(hung) >= 2 and apps_ok:
        return {'diagnosis': 'The reverse proxy accepts connections but does not answer (stuck), '
                             'while the apps answer directly. Every site behind the proxy is '
                             'unreachable. Restarting the reverse proxy container usually fixes it.'}
    return {}


# ---------------------------------------------------------------- containers (via helper)

def _read_jsonl(path):
    rows = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return rows


def containers_by_name():
    try:
        ps = _read_jsonl(os.path.join(STATUS_DIR, 'ps.jsonl'))
        insp = {r['name'].lstrip('/'): r for r in _read_jsonl(os.path.join(STATUS_DIR, 'inspect.jsonl'))}
    except (FileNotFoundError, KeyError):
        return None
    out = {}
    for p in ps:
        n = p.get('name')
        out[n] = {**p, **{k: v for k, v in insp.get(n, {}).items() if k != 'name'}}
    return out


def _short(c):
    if not c:
        return None
    keep = ('name', 'state', 'status', 'health', 'restarts', 'started', 'exit_code', 'oom_killed')
    return {k: c.get(k) for k in keep if c.get(k) not in (None, '', '0001-01-01T00:00:00Z')}


def container_status(name=None):
    cs = containers_by_name()
    if cs is None:
        return {'error': 'container status not available (the status helper container is not running)'}
    try:
        age = round(time.time() - os.path.getmtime(os.path.join(STATUS_DIR, 'ps.jsonl')))
    except OSError:
        age = None
    rows = list(cs.values())
    if name:
        key = str(name).strip().lower()
        rows = [c for c in rows if key in c['name'].lower() or key in (c.get('project') or '').lower()]
    else:  # leave out long-dead leftovers unless asked
        rows = [c for c in rows if c.get('state') != 'created' and not
                (c.get('state') == 'exited' and 'years ago' in (c.get('status') or ''))]
    rows.sort(key=lambda c: (c.get('project') or '~', c['name']))
    return {'snapshot_age_seconds': age, 'containers': [
        {**_short(c), 'project': c.get('project'), 'image': c.get('image')} for c in rows]}


# ---------------------------------------------------------------- host load

def host_health():
    out = {}
    try:
        la = open('/proc/loadavg').read().split()
        out['load_1_5_15min'] = [float(x) for x in la[:3]]
        out['cpu_cores'] = os.cpu_count()
        mem = {}
        for line in open('/proc/meminfo'):
            k, v = line.split(':', 1)
            mem[k] = int(v.split()[0]) // 1024  # MiB
        out['memory_mib'] = {'total': mem.get('MemTotal'), 'available': mem.get('MemAvailable'),
                             'swap_used': (mem.get('SwapTotal', 0) - mem.get('SwapFree', 0))}
        up = float(open('/proc/uptime').read().split()[0])
        out['uptime'] = f'{int(up // 86400)}d {int(up % 86400 // 3600)}h {int(up % 3600 // 60)}m'
    except (OSError, ValueError) as e:
        out['error'] = str(e)
    return out
