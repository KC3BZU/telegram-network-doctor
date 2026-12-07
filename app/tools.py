"""Network diagnostics: DNS lookups, Pi-hole v6 API reads, a public website check, and the
two Pi-hole allowlist writes.

The model never calls allowlist_add/allowlist_remove directly: bot.py only runs them after an
allowed user taps Allow on a proposal.
"""
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import dns.edns
import dns.exception
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdatatype
import dns.resolver
import dns.reversename


def _api_base(url):
    url = (url or '').strip().rstrip('/')
    if not url:
        return ''
    if '://' not in url:
        url = 'http://' + url
    return url if url.endswith('/api') else url + '/api'


def _server(value, default_port=53):
    """'192.0.2.1' or '192.0.2.1:5353' or '[2001:db8::1]:53' -> (ip, port); '' -> None.
    A host name is resolved once, here."""
    value = (value or '').strip()
    if not value:
        return None
    host, port = value, default_port
    m = re.match(r'^\[(.+)\](?::(\d+))?$', value)
    if m:
        host, port = m.group(1), int(m.group(2) or default_port)
    elif value.count(':') == 1:
        host, p = value.split(':')
        port = int(p)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        host = socket.getaddrinfo(host, None, proto=socket.IPPROTO_UDP)[0][4][0]
    return host, port


PIHOLE_API = _api_base(os.environ.get('PIHOLE_URL', 'http://pihole'))
PIHOLE_VERIFY_TLS = os.environ.get('PIHOLE_VERIFY_TLS', '1').strip().lower() not in ('0', 'false', 'no', 'off')
PUBLIC_DNS = os.environ.get('PUBLIC_DNS', '1.1.1.1')
_pihole_dns_setting = os.environ.get('PIHOLE_DNS', '')
_lan_dns_setting = os.environ.get('LAN_DNS', '')
_resolved = {}
# Names that stay on the LAN: never sent to PUBLIC_DNS. LOCAL_DOMAINS adds your own suffixes.
LOCAL_SUFFIXES = ('local', 'lan', 'home.arpa', 'internal', 'localhost')
LOCAL_DOMAINS = tuple(d.strip().lower().strip('.') for d in
                      re.split(r'[\s,]+', os.environ.get('LOCAL_DOMAINS', '')) if d.strip('. '))


def pihole_dns():
    """Where to send DNS queries for Pi-hole: PIHOLE_DNS, else the host in PIHOLE_URL."""
    if 'pihole' not in _resolved:
        _resolved['pihole'] = _server(_pihole_dns_setting or urllib.parse.urlsplit(PIHOLE_API).hostname)
    return _resolved['pihole']


def lan_dns():
    """An optional unfiltered resolver on the LAN (often the router): LAN_DNS."""
    if 'lan' not in _resolved:
        _resolved['lan'] = _server(_lan_dns_setting)
    return _resolved['lan']


DOMAIN = re.compile(r'^(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]{0,62})(?:\.[a-z0-9_-]{1,63})*$')
BLOCKED_STATUSES = {
    'GRAVITY', 'REGEX', 'DENYLIST', 'GRAVITY_CNAME', 'REGEX_CNAME', 'DENYLIST_CNAME',
    'EXTERNAL_BLOCKED_IP', 'EXTERNAL_BLOCKED_NULL', 'EXTERNAL_BLOCKED_NXRA',
    'EXTERNAL_BLOCKED_EDE15', 'SPECIAL_DOMAIN',
}


class ToolError(Exception):
    """A problem the model should see as the tool's error result."""


# ---------------------------------------------------------------- helpers

def clean_domain(value, wild=False):
    d = str(value).strip().lower().rstrip('.')
    for prefix in ('https://', 'http://'):
        if d.startswith(prefix):
            d = d[len(prefix):].split('/', 1)[0].split(':', 1)[0]
    if d.startswith('*.'):
        d, wild = d[2:], True
    if not DOMAIN.match(d):
        raise ToolError(f'not a domain name: {value!r}')
    if wild and '.' not in d:
        raise ToolError(f'refusing a wildcard on a whole top-level domain: {d!r}')
    return d


def wild_regex(domain):
    """Pi-hole's own wildcard form (same as `pihole allow --wild`)."""
    return r'(\.|^)' + re.escape(domain).replace(r'\-', '-') + '$'


def is_local_name(name):
    """True for names the public resolver must not see: single-label names, .local, .lan,
    .home.arpa, .internal, .localhost, anything under LOCAL_DOMAINS, and reverse-lookup names
    (in-addr.arpa / ip6.arpa) of addresses that aren't public."""
    n = str(name).strip().lower().rstrip('.')
    if '.' not in n:
        return True
    for suffix in LOCAL_SUFFIXES + LOCAL_DOMAINS:
        if n == suffix or n.endswith('.' + suffix):
            return True
    if n.endswith('.in-addr.arpa') or n.endswith('.ip6.arpa'):
        try:
            return not ipaddress.ip_address(dns.reversename.to_address(dns.name.from_text(n))).is_global
        except Exception:
            return True  # a partial reverse zone: can't tell, so keep it local
    return False


LOCAL_SKIP = ('skipped: a local or private name, so it was not sent to the public resolver '
              '(see LOCAL_DOMAINS)')


def stamp(t):
    if not t:
        return 'never'
    return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(float(t)))


# ---------------------------------------------------------------- Pi-hole API

class RedirectRefused(urllib.error.URLError):
    """The Pi-hole API answered with a redirect. Names both ends, never the password or sid."""

    def __init__(self, url, code, location):
        p = urllib.parse.urlsplit(url)
        self.url, self.code, self.location = url, code, location
        super().__init__(f'Pi-hole at {p.scheme}://{p.netloc} answered HTTP {code} redirecting to '
                         f'{location}; requests that carry the password or session never follow '
                         'redirects, so set PIHOLE_URL to the final address (scheme, host and port)')

    def __str__(self):
        return self.reason


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """urllib's default redirect handler re-sends request headers (X-FTL-SID) to the new address,
    even another host or plain http. Pi-hole API requests fail instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        fp.close()
        raise RedirectRefused(req.full_url, code, newurl)


class PiHole:
    """Pi-hole v6 REST API client. Logs in with PIHOLE_PASSWORD (an app password works) when
    one is set, keeps the session, and logs in again when it expires."""

    def __init__(self, base, password=None, verify_tls=True):
        self.base, self.password = base, password
        self.sid, self.lock = None, threading.Lock()
        self.ctx = None
        if base.startswith('https://') and not verify_tls:
            self.ctx = ssl.create_default_context()
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE
        handlers = [_RefuseRedirects] + ([urllib.request.HTTPSHandler(context=self.ctx)] if self.ctx else [])
        self.opener = urllib.request.build_opener(*handlers)

    def _raw(self, method, path, body=None, params=None, sid=None):
        url = self.base + path
        if params:
            url += '?' + urllib.parse.urlencode(params)
        data = json.dumps(body).encode() if body is not None else None
        headers = {'Accept': 'application/json', 'Content-Type': 'application/json'}
        if sid:
            headers['X-FTL-SID'] = sid
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        with self.opener.open(req, timeout=45) as r:
            raw = r.read()
        return json.loads(raw) if raw else {}

    def login(self):
        try:
            r = self._raw('POST', '/auth', body={'password': self.password or ''})
        except RedirectRefused as e:
            raise ToolError(str(e)) from None
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise ToolError('Pi-hole rejected PIHOLE_PASSWORD (use the web password or an app '
                                'password from Settings > Web interface / API)') from None
            raise ToolError(f'Pi-hole login: HTTP {e.code}') from None
        except (urllib.error.URLError, OSError) as e:
            raise ToolError(f'Pi-hole API unreachable at {self.base} ({e})') from None
        s = r.get('session') or {}
        if not s.get('valid'):
            raise ToolError(f'Pi-hole login failed: {s.get("message") or "invalid session"}')
        self.sid = s.get('sid')  # None when Pi-hole has no password set

    def call(self, method, path, body=None, params=None):
        for attempt in (1, 2):
            with self.lock:
                if self.password and not self.sid:
                    self.login()
                sid = self.sid
            try:
                return self._raw(method, path, body, params, sid)
            except RedirectRefused as e:
                raise ToolError(str(e)) from None
            except urllib.error.HTTPError as e:
                if e.code == 401 and attempt == 1:
                    with self.lock:
                        if not self.password:
                            raise ToolError('Pi-hole asks for a password: set PIHOLE_PASSWORD '
                                            '(an app password is best)') from None
                        self.sid = None
                    continue
                detail = e.read()[:300].decode(errors='replace')
                raise ToolError(f'Pi-hole API {method} {path}: HTTP {e.code} {detail}') from None
            except (urllib.error.URLError, OSError) as e:
                raise ToolError(f'Pi-hole API unreachable ({e}); Pi-hole may be down') from None
        raise ToolError('Pi-hole session could not be renewed')


_client = None


def configure(password=None):
    global _client
    _client = PiHole(PIHOLE_API, password, PIHOLE_VERIFY_TLS)


def pihole(method, path, body=None, params=None):
    if _client is None:
        configure()
    return _client.call(method, path, body, params)


# ---------------------------------------------------------------- DNS

def _ask(server, name, rtype):
    if not server:
        return {'result': 'not configured'}
    ip, port = server
    label = ip if port == 53 else f'{ip}:{port}'
    q = dns.message.make_query(name, rtype, use_edns=0)
    t0 = time.monotonic()
    try:
        resp = dns.query.udp(q, ip, port=port, timeout=4)
    except dns.exception.Timeout:
        return {'server': label, 'result': 'TIMEOUT (no answer in 4 s)'}
    except OSError as e:
        return {'server': label, 'result': f'ERROR {e}'}
    ms = round((time.monotonic() - t0) * 1000)
    out = {'server': label, 'rcode': dns.rcode.to_text(resp.rcode()), 'ms': ms, 'answers': []}
    for rrset in resp.answer:
        for rd in rrset:
            out['answers'].append(f'{rrset.name} {dns.rdatatype.to_text(rrset.rdtype)} {rd.to_text()}')
    try:
        ede = [f'EDE {o.code}: {o.text or ""}'.strip() for o in resp.extended_errors()]
    except AttributeError:
        ede = []
    if ede:
        out['extended_errors'] = ede
    blocked_ips = {'0.0.0.0', '::'}
    if any(a.split()[-1] in blocked_ips for a in out['answers']) or any('EDE 15' in e for e in ede):
        out['looks_blocked'] = True
    return out


def dns_lookup(name, record_type='A'):
    name = clean_domain(name)
    rtype = str(record_type or 'A').upper()
    if rtype not in ('A', 'AAAA', 'CNAME', 'HTTPS', 'TXT', 'MX', 'NS'):
        raise ToolError(f'unsupported record type {rtype}')
    out = {'name': name, 'type': rtype, 'pihole': _ask(pihole_dns(), name, rtype)}
    if lan_dns():
        out['lan resolver (unfiltered)'] = _ask(lan_dns(), name, rtype)
    if is_local_name(name):
        out['public resolver (unfiltered)'] = {'result': LOCAL_SKIP}
    else:
        out['public resolver (unfiltered)'] = _ask(_server(PUBLIC_DNS), name, rtype)
    return out


# ---------------------------------------------------------------- Pi-hole reads

def pihole_status():
    blocking = pihole('GET', '/dns/blocking')
    s = pihole('GET', '/stats/summary')
    q, g = s.get('queries', {}), s.get('gravity', {})
    return {
        'blocking': blocking.get('blocking'), 'blocking_timer': blocking.get('timer'),
        'queries_today': q.get('total'), 'blocked_today': q.get('blocked'),
        'percent_blocked': round(q.get('percent_blocked') or 0, 1),
        'domains_on_blocklists': g.get('domains_being_blocked'),
        'blocklists_last_updated': stamp(g.get('last_update')),
        'active_clients': s.get('clients', {}).get('active'),
    }


def why_blocked(domain):
    """Which allow/deny entries and blocklists match DOMAIN, and its recent queries."""
    d = clean_domain(domain)
    res = pihole('GET', '/search/' + urllib.parse.quote(d, safe=''),
                 params={'partial': 'false', 'N': 20}).get('search', {})
    entries = [{'list': f"{e.get('type')}/{e.get('kind')}", 'entry': e.get('domain'),
                'enabled': e.get('enabled'), 'comment': e.get('comment')}
               for e in res.get('domains', [])]
    lists = [{'list': g.get('type'), 'entry': g.get('domain'), 'adlist': g.get('address'),
              'adlist_comment': g.get('comment'), 'enabled': g.get('enabled')}
             for g in res.get('gravity', [])]
    recent = pihole('GET', '/queries', params={'domain': d, 'length': 15,
                                               'from': int(time.time()) - 86400})
    return {
        'domain': d,
        'allow_or_deny_entries_matching': entries,
        'blocklist_entries_matching': lists,
        'queries_last_24h_newest_first': [_q(x) for x in recent.get('queries', [])],
        'note': 'Regex entries only show here if they match this exact name. '
                'A CNAME target can also be what is blocked (status *_CNAME).',
    }


_names = {}


def device_name(ip):
    """Host name for a private IP by reverse DNS, cached 10 min. Asks LAN_DNS (the router
    usually knows its DHCP clients' names) if set, else Pi-hole."""
    if not ip:
        return None
    hit = _names.get(ip)
    if hit and time.time() - hit[1] < 600:
        return hit[0]
    name = None
    try:
        server = lan_dns() or pihole_dns()
        if server and ipaddress.ip_address(ip).is_private:
            q = dns.message.make_query(dns.reversename.from_address(ip), 'PTR')
            r = dns.query.udp(q, server[0], port=server[1], timeout=1.5)
            for rrset in r.answer:
                for rd in rrset:
                    name = rd.to_text().rstrip('.')
    except Exception:
        pass
    _names[ip] = (name, time.time())
    return name


def _q(x):
    c = x.get('client') or {}
    return {'time': stamp(x.get('time')), 'client': c.get('name') or device_name(c.get('ip')) or c.get('ip'),
            'client_ip': c.get('ip'), 'domain': x.get('domain'), 'type': x.get('type'),
            'status': x.get('status'), 'blocked': x.get('status') in BLOCKED_STATUSES,
            'cname': x.get('cname'), 'reply': (x.get('reply') or {}).get('type')}


# Recent-query scans page through Pi-hole's log (newest first) in PAGE-row pages, at most
# MAX_PAGES requests per call. Filters Pi-hole supports are applied there, so a page holds only
# candidate rows; a scan that stops at the cap says how much of the window it covered.
QUERY_PAGE_ROWS = 1000
QUERY_MAX_PAGES = 10


def recent_queries(minutes=15, client=None, domain_contains=None, only_blocked=True, limit=60):
    minutes = max(1, min(int(minutes or 15), 24 * 60))
    limit = max(1, min(int(limit or 60), 150))
    until = int(time.time()) + 1
    since = until - 1 - minutes * 60
    # Pi-hole v6 /api/queries: from (inclusive) and until (exclusive) timestamps, domain and
    # client_ip (exact or * wildcards), upstream=blocklist (every blocked status), and
    # cursor + start + length for paging a fixed snapshot of the log.
    params = {'from': since, 'until': until}
    by_name = needle = None
    if client:
        client = str(client).strip()
        try:
            ipaddress.ip_address(client)
            params['client_ip'] = client
        except ValueError:
            by_name = client.lower()  # names may come from reverse DNS, so filter here
    if domain_contains:
        needle = clean_domain(domain_contains)
        params['domain'] = '*' + needle + '*'
    if only_blocked:
        params['upstream'] = 'blocklist'

    rows, examined, pages, cursor, oldest, complete = [], 0, 0, None, None, False
    while pages < QUERY_MAX_PAGES:
        page = dict(params, length=QUERY_PAGE_ROWS, start=pages * QUERY_PAGE_ROWS)
        if cursor is not None:
            page['cursor'] = cursor  # newer queries arriving mid-scan don't shift the pages
        r = pihole('GET', '/queries', params=page)
        pages += 1
        batch = r.get('queries') or []
        if cursor is None:
            cursor = r.get('cursor')
        examined += len(batch)
        for x in batch:
            t = x.get('time')
            if t is not None and (oldest is None or t < oldest):
                oldest = t
            rows.append(_q(x))
        if len(batch) < QUERY_PAGE_ROWS or cursor is None:
            complete = len(batch) < QUERY_PAGE_ROWS
            break

    # Pi-hole already filtered these; checking again costs nothing and keeps LIKE's _ honest
    if needle:
        rows = [r for r in rows if needle in (r['domain'] or '')]
    if by_name:
        rows = [r for r in rows if by_name in (r['client'] or '').lower()]
    if only_blocked:
        rows = [r for r in rows if r['blocked']]

    covered_from = since if complete else (oldest if oldest is not None else until)
    out = {'window_minutes': minutes, 'window_from': stamp(since), 'window_until': stamp(until),
           'filter_client': client, 'filter_domain_contains': needle,
           'only_blocked': bool(only_blocked),
           'scan': {'pages': pages, 'rows_examined': examined,
                    'covered_from': stamp(covered_from), 'covered_until': stamp(until),
                    'covered_minutes': round((until - covered_from) / 60, 1)},
           'partial': not complete,
           'matching_rows': len(rows),
           'groups_total': len({(r['domain'], r['status']) for r in rows})}
    out['domains'] = group_queries(rows, limit)
    out['groups_returned'] = len(out['domains'])
    if not complete:
        out['note'] = (f'Partial: stopped after {pages} pages ({examined} rows), so only the '
                       f'newest {out["scan"]["covered_minutes"]} of {minutes} minutes were '
                       'examined. matching_rows counts only that span. Narrow the window or '
                       'filter by device or domain to see all of it.')
    elif out['groups_total'] > out['groups_returned']:
        out['note'] = (f'Showing the {out["groups_returned"]} most recent of '
                       f'{out["groups_total"]} domain/status groups.')
    return out


def group_queries(rows, limit=60):
    """Group by domain + status so one chatty app doesn't drown everything else."""
    groups = {}
    for r in rows:
        k = (r['domain'], r['status'])
        g = groups.setdefault(k, {'domain': r['domain'], 'status': r['status'], 'count': 0,
                                  'clients': set(), 'last_seen': r['time'], 'cname': r['cname']})
        g['count'] += 1
        g['clients'].add(r['client'])
        g['last_seen'] = max(g['last_seen'], r['time'])
    out = sorted(groups.values(), key=lambda g: g['last_seen'], reverse=True)[:limit]
    for g in out:
        g['clients'] = sorted(c for c in g['clients'] if c)
    return out


def list_devices():
    devs = pihole('GET', '/network/devices', params={'max_devices': 60, 'max_addresses': 3})
    devices = devs.get('devices', [])
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(device_name, [i.get('ip') for d in devices for i in (d.get('ips') or [])]))
    out = []
    for d in devices:
        ips = d.get('ips') or []
        names = sorted({i.get('name') or device_name(i.get('ip')) for i in ips} - {None})
        out.append({'names': names, 'ips': [i.get('ip') for i in ips], 'vendor': d.get('macVendor'),
                    'last_query': stamp(d.get('lastQuery')), 'queries': d.get('numQueries'),
                    '_t': d.get('lastQuery') or 0})
    out.sort(key=lambda d: d['_t'], reverse=True)
    for d in out:
        del d['_t']
    return {'devices': [d for d in out if d['queries']][:50]}


def list_allowlist():
    out = []
    for e in pihole('GET', '/domains/allow').get('domains', []):
        out.append({'kind': e.get('kind'), 'entry': e.get('domain'), 'enabled': e.get('enabled'),
                    'comment': e.get('comment'), 'added': stamp(e.get('date_added'))})
    return {'allowlist': out}


def find_allow_entry(domain, wild):
    kind = 'regex' if wild else 'exact'
    entry = wild_regex(domain) if wild else domain
    for e in pihole('GET', '/domains/allow/' + kind).get('domains', []):
        if e.get('domain') == entry:
            return e
    return None


def restorable(e):
    """The parts of an allow entry that Undo restores and that approvals compare; None = no entry."""
    if not e:
        return None
    return {'comment': e.get('comment') or '', 'groups': sorted(e.get('groups') or []),
            'enabled': bool(e.get('enabled'))}


def group_names():
    """{group id: name}; {} when Pi-hole won't say (names are only for display)."""
    try:
        return {g['id']: g.get('name') for g in pihole('GET', '/groups').get('groups', []) if 'id' in g}
    except (ToolError, KeyError, TypeError, AttributeError):
        return {}


# ---------------------------------------------------------------- website check

def _public_ip(host):
    r = dns.resolver.Resolver(configure=False)
    ip, port = _server(PUBLIC_DNS)
    r.nameservers, r.port, r.lifetime = [ip], port, 5
    try:
        ans = r.resolve(host, 'A')
    except Exception as e:  # NXDOMAIN, NoAnswer, timeout
        raise ToolError(f'public DNS could not resolve {host}: {type(e).__name__}') from None
    ips = [a.to_text() for a in ans]
    good = [ip for ip in ips if ipaddress.ip_address(ip).is_global]
    if not good:
        raise ToolError(f'{host} resolves to non-public addresses {ips}; not testing LAN hosts')
    return good[0]


def _cert_summary(cert):
    """Issuer organisation (or CN) and expiry of a verified peer certificate."""
    if not cert:
        return {}
    issuer = {k: v for rdn in cert.get('issuer', ()) for k, v in rdn}
    out = {'issuer': (issuer.get('organizationName') or issuer.get('commonName') or '')[:80] or None}
    if cert.get('notAfter'):
        expires = ssl.cert_time_to_seconds(cert['notAfter'])
        out['expires'] = time.strftime('%Y-%m-%d', time.gmtime(expires))
        out['days_left'] = int((expires - time.time()) // 86400)
    return out


def _redirect(location, scheme, host):
    """Where a redirect points: scheme and host only, never the path or query."""
    t = urllib.parse.urlsplit(location.strip())
    to_host = (t.hostname or host or '').lower()[:253]
    to_scheme = t.scheme.lower() if t.scheme.lower() in ('http', 'https') else scheme
    return {'scheme': to_scheme, 'host': to_host, 'same_host': to_host == host}


def http_check(url):
    """Fetch URL's first response, resolving through public DNS (so Pi-hole is bypassed).
    Shows whether the site itself answers. Public addresses only.

    The query string and fragment are dropped before anything else: they are not sent, logged
    or returned. The result is diagnostic fields only (status, redirect host, TLS issuer and
    expiry, timing), never raw header text."""
    if '://' not in url:
        url = 'https://' + url
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ('http', 'https') or not u.hostname:
        raise ToolError('only http(s) URLs')
    try:
        ipaddress.ip_address(u.hostname)
        raise ToolError('give a host name, not an IP address')
    except ValueError:
        pass
    host = clean_domain(u.hostname)
    if is_local_name(host):
        raise ToolError(f'{host} is a local name; website_check only tests public sites and does '
                        'not send local names to the public resolver')
    try:
        port = u.port or (443 if u.scheme == 'https' else 80)
    except ValueError:
        raise ToolError('bad port') from None
    if port not in (80, 443, 8080, 8443):
        raise ToolError('only ports 80, 443, 8080, 8443')
    path = urllib.parse.quote(u.path or '/', safe="/%:@!$&'()*+,;=-._~")
    out = {'url': f'{u.scheme}://{host}:{port}{path}'}
    if u.query or u.fragment:
        out['query_removed'] = True
    t0 = time.monotonic()
    ip = _public_ip(host)
    out['ip_from_public_dns'] = ip
    t1 = time.monotonic()
    try:
        sock = socket.create_connection((ip, port), timeout=8)
    except OSError as e:
        out['result'] = f'TCP connect failed: {e.strerror or type(e).__name__}'
        return out
    t2 = time.monotonic()
    try:
        if u.scheme == 'https':
            ctx = ssl.create_default_context()
            try:
                sock = ctx.wrap_socket(sock, server_hostname=host)
            except ssl.SSLCertVerificationError as e:
                out['result'] = f'TLS certificate problem: {e.verify_message}'
                return out
            except (ssl.SSLError, OSError) as e:
                out['result'] = f'TLS handshake failed: {getattr(e, "reason", None) or type(e).__name__}'
                return out
            out['tls'] = {'version': sock.version(), **_cert_summary(sock.getpeercert())}
        sock.settimeout(10)
        sock.sendall((f'GET {path} HTTP/1.1\r\nHost: {host}\r\n'
                      'User-Agent: Mozilla/5.0 telegram-network-doctor\r\n'
                      'Accept: */*\r\nConnection: close\r\n\r\n').encode())
        buf = b''
        while b'\r\n\r\n' not in buf and len(buf) < 32768:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        t4 = time.monotonic()
    except OSError as e:
        out['result'] = f'no HTTP response: {e.strerror or type(e).__name__}'
        return out
    finally:
        sock.close()
    out['ms'] = {'dns': round((t1 - t0) * 1000), 'connect': round((t2 - t1) * 1000),
                 'first_response': round((t4 - t2) * 1000)}
    head = buf.split(b'\r\n\r\n', 1)[0].decode('latin-1').split('\r\n')
    m = re.match(r'^HTTP/(\d(?:\.\d)?) (\d{3})\b', head[0] if head else '')
    if not m:
        out['result'] = 'empty response' if not buf else 'not an HTTP response'
        return out
    out['http'], out['status'] = m.group(1), int(m.group(2))
    out['result'] = f'HTTP {out["status"]}'
    hdrs = {}
    for line in head[1:]:
        k, _, v = line.partition(':')
        hdrs[k.strip().lower()] = v.strip()
    if 300 <= out['status'] < 400 and hdrs.get('location'):
        out['redirect'] = _redirect(hdrs['location'], u.scheme, host)
    ctype = hdrs.get('content-type', '').split(';', 1)[0].strip().lower()
    if re.match(r'^[a-z0-9.+-]{1,40}/[a-z0-9.+-]{1,60}$', ctype):
        out['content_type'] = ctype
    if 'cf-ray' in hdrs:
        out['behind_cloudflare'] = True
    return out


# ---------------------------------------------------------------- writes (only after a tap)

def allowlist_add(domain, wild, comment, groups=(0,), enabled=True):
    """Add an allow entry. groups/enabled default to a new rule in the Default group; Undo passes
    the saved values to put a removed entry back exactly as it was."""
    kind = 'regex' if wild else 'exact'
    entry = wild_regex(domain) if wild else domain
    r = pihole('POST', '/domains/allow/' + kind, body={'domain': entry, 'comment': comment,
                                                       'groups': list(groups), 'enabled': bool(enabled)})
    errs = (r.get('processed') or {}).get('errors') or []
    if errs:
        raise ToolError(f'Pi-hole refused: {errs}')
    return entry


def allowlist_remove(domain, wild):
    kind = 'regex' if wild else 'exact'
    entry = wild_regex(domain) if wild else domain
    pihole('DELETE', f'/domains/allow/{kind}/' + urllib.parse.quote(entry, safe=''))
    return entry


# ---------------------------------------------------------------- what the model provider sees
#
# Every read tool's result goes through minimize() before it is sent to the model (bot.run_tool),
# so this is the one place that decides what leaves the house. PROVIDER_DETAIL=full sends results
# unchanged; minimal (the default) keeps what diagnosis needs (domain names, device names, block
# status, counts, resolver answers' shape) and replaces or drops the rest:
#   - IP addresses become stable aliases for the conversation: device-N for a LAN or other
#     non-public address, public-N for an internet address, and a role name (pihole, pihole-dns,
#     lan-dns, public-dns) for the resolvers the operator configured. 0.0.0.0, ::, 127.0.0.1
#     and ::1 stay: they are Pi-hole's block answers and identify nothing.
#   - MAC addresses become [mac]. Times lose their seconds (to the minute).
#   - Pi-hole comments on allow/deny entries and blocklists are dropped; blocklist URLs lose
#     their query string and user info. why_blocked's raw query rows are grouped like
#     recent_queries. Long lists are capped, with the total count.

PROVIDER_DETAILS = ('minimal', 'full')
PROVIDER_DETAIL = os.environ.get('PROVIDER_DETAIL', 'minimal').strip().lower() or 'minimal'
MIN_GROUPS = 40        # recent_queries domain groups
MIN_CLIENTS = 5        # device names listed per group
MIN_DEVICES = 30       # list_devices
MIN_ALLOW = 100        # list_allowlist
KEEP_IPS = {'0.0.0.0', '::', '127.0.0.1', '::1'}

_ADDR = re.compile(r'(?<![\w%])[0-9A-Fa-f:.]{2,}(?:%[\w.-]+)?(?![\w])')
_MAC = re.compile(r'(?<![\w:-])[0-9A-Fa-f]{2}(?:([:-])[0-9A-Fa-f]{2})(?:\1[0-9A-Fa-f]{2}){4}(?![\w:-])')
_SECONDS = re.compile(r'(?<![\d:])(\d{1,2}:\d{2}):\d{2}(?:\.\d+)?(?![\d:])')


def _literal_ip(value):
    """The IP in a configured 'ip', 'ip:port' or '[ip]:port' setting, without resolving names."""
    value = (value or '').strip()
    m = re.match(r'^\[(.+)\](?::\d+)?$', value)
    host = m.group(1) if m else (value.split(':')[0] if value.count(':') == 1 else value)
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None


def _infrastructure():
    """{ip: role} for the resolvers and Pi-hole the operator configured. Uses addresses already
    resolved (by a lookup) or written as literal IPs; never resolves anything itself."""
    roles = {}
    cands = [('public-dns', _literal_ip(PUBLIC_DNS)),
             ('lan-dns', (_resolved.get('lan') or (None,))[0] or _literal_ip(_lan_dns_setting)),
             ('pihole-dns', (_resolved.get('pihole') or (None,))[0] or _literal_ip(_pihole_dns_setting)),
             ('pihole', _literal_ip(urllib.parse.urlsplit(PIHOLE_API).hostname or ''))]
    for role, ip in cands:
        if ip:
            roles.setdefault(str(ipaddress.ip_address(ip)), role)
    if len({r for r in roles.values() if r.startswith('pihole')}) == 1:  # one Pi-hole address
        roles = {ip: 'pihole' if r.startswith('pihole') else r for ip, r in roles.items()}
    return roles


class Aliases:
    """IP <-> alias for one conversation, so the model can say 'device-3 asked for X 5 times' and
    pass device-3 back as a tool argument. Thread-safe: read tools run side by side."""

    def __init__(self):
        self.lock = threading.Lock()
        self.by_ip, self.by_alias, self.counts = {}, {}, {}

    def alias(self, ip):
        ip = str(ip)
        if ip in KEEP_IPS:
            return ip
        with self.lock:
            if ip not in self.by_ip:
                label = _infrastructure().get(ip)
                if not label:
                    kind = 'public' if ipaddress.ip_address(ip).is_global else 'device'
                    self.counts[kind] = self.counts.get(kind, 0) + 1
                    label = f'{kind}-{self.counts[kind]}'
                    self.by_alias[label] = ip  # only device-N / public-N map back
                self.by_ip[ip] = label
            return self.by_ip[ip]

    def ip(self, alias):
        with self.lock:
            return self.by_alias.get(str(alias).strip().lower())


def _addr(m, aliases):
    tok = m.group(0)
    core = tok.split('%', 1)[0]  # an IPv6 zone (%en0) goes too
    tail = ''
    while core and core[-1] in '.:':
        core, tail = core[:-1], core[-1] + tail
    try:
        ip = ipaddress.ip_address(core)
    except ValueError:
        host, sep, port = core.rpartition(':')  # ip:port
        try:
            if not sep or not port.isdigit():
                return tok
            ip, tail = ipaddress.ip_address(host), ':' + port + tail
            if ip.version != 4:
                return tok
        except ValueError:
            return tok
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return aliases.alias(ip) + tail


def scrub_text(text, aliases):
    """MACs, IPs and seconds out of one string (see the comment above)."""
    text = _MAC.sub('[mac]', text)
    text = _ADDR.sub(lambda m: _addr(m, aliases), text)
    return _SECONDS.sub(r'\1', text)


def _scrub(value, aliases):
    if isinstance(value, str):
        return scrub_text(value, aliases)
    if isinstance(value, dict):
        return {k: _scrub(v, aliases) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_scrub(v, aliases) for v in value]
    return value


def _url_without_secrets(url):
    try:
        u = urllib.parse.urlsplit(str(url))
        host = u.hostname or ''
        if u.port:
            host += f':{u.port}'
        return urllib.parse.urlunsplit((u.scheme, host, u.path, '', ''))
    except ValueError:
        return None


def _cap_clients(group):
    names = group.get('clients') or []
    if len(names) > MIN_CLIENTS:
        group = dict(group, clients=names[:MIN_CLIENTS], clients_total=len(names))
    return group


def _shape(name, r):
    """Per-tool trimming before the generic scrub. r is a fresh copy, safe to change."""
    if name == 'recent_queries':
        groups = r.get('domains') or []
        if len(groups) > MIN_GROUPS:
            r['domains'] = groups[:MIN_GROUPS]
            r['groups_returned'] = MIN_GROUPS
            r['note'] = ((r.get('note') or '') + f' Showing the {MIN_GROUPS} most recent of '
                         f'{r.get("groups_total", len(groups))} domain/status groups; filter by '
                         'device or domain to see others.').strip()
        r['domains'] = [_cap_clients(g) for g in r.get('domains') or []]
    elif name == 'why_blocked':
        for e in r.get('allow_or_deny_entries_matching') or []:
            e.pop('comment', None)
        for e in r.get('blocklist_entries_matching') or []:
            e.pop('adlist_comment', None)
            if e.get('adlist'):
                e['adlist'] = _url_without_secrets(e['adlist'])
        rows = r.pop('queries_last_24h_newest_first', None) or []
        r['queries_last_24h'] = [_cap_clients(g) for g in group_queries(rows)]
        r['queries_last_24h_rows'] = len(rows)
    elif name == 'list_devices':
        devs = r.get('devices') or []
        r['devices'] = [{'names': d.get('names'), 'addresses': d.get('ips'),
                         'vendor': d.get('vendor'), 'last_query': d.get('last_query'),
                         'queries': d.get('queries')} for d in devs[:MIN_DEVICES]]
        if len(devs) > MIN_DEVICES:
            r['devices_total'] = len(devs)
    elif name == 'list_allowlist':
        entries = r.get('allowlist') or []
        r['allowlist'] = [{k: v for k, v in e.items() if k != 'comment'} for e in entries[:MIN_ALLOW]]
        if len(entries) > MIN_ALLOW:
            r['allowlist_total'] = len(entries)
    return r


def minimize(name, result, aliases, detail=None):
    """What the model provider gets from read tool NAME: RESULT unchanged with detail 'full',
    else trimmed by _shape and scrubbed (aliases, no MACs, no seconds)."""
    if (detail or PROVIDER_DETAIL) == 'full':
        return result
    if isinstance(result, dict):
        result = _shape(name, json.loads(json.dumps(result, default=str)))
    return _scrub(result, aliases)


def unalias_args(args, aliases):
    """A device the model names by alias (recent_queries client='device-3') gets its address
    back, so Pi-hole can filter on it. Only the client argument takes a device."""
    if not isinstance(args, dict) or not isinstance(args.get('client'), str):
        return args
    ip = aliases.ip(args['client'])
    return dict(args, client=ip) if ip else args
