"""telegram-network-doctor: a private Telegram bot that answers "is our network blocking X?"
with Claude.

- Long-polls Telegram (no inbound port). Only user IDs in TELEGRAM_ALLOWED_USERS, in private chats.
- Claude gets the read-only tools in tools.py (and services.py, when set up) and one
  propose-only write tool. A proposal becomes a Telegram message with Allow / Cancel buttons;
  only a tap applies it.
- Every applied change: Pi-hole comment "network-doctor: <who>: <why>", /data/audit.jsonl, an
  Undo button, and an FYI to the other allowed users.
- Spend: usage per call in /data/usage.jsonl, daily cap DAILY_BUDGET_USD.
"""
import datetime
import json
import logging
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import anthropic

import services
import tools
import watch

# ---------------------------------------------------------------- config

def secret(name, required=True):
    """A credential from, in order: the env var NAME, a file named by NAME_FILE, or
    /run/secrets/<name> (Docker/Compose secrets). Empty or missing -> None, or exit if required."""
    val = os.environ.get(name, '').strip()
    path = os.environ.get(name + '_FILE') or os.path.join(
        os.environ.get('SECRETS_DIR', '/run/secrets'), name.lower())
    if not val and os.path.isfile(path):
        with open(path) as f:
            val = f.read().strip()
    if not val and required:
        sys.exit(f'network-doctor: {name} is not set (env var {name}, {name}_FILE, or {path})')
    return val or None


def env_bool(k, default):
    return os.environ.get(k, default).strip().lower() in ('1', 'true', 'yes', 'on')


def parse_users(value):
    """"123456789:Sam,987654321:Robin" -> {123456789: "Sam", ...}"""
    users = {}
    for part in (value or '').replace(' ', '').split(','):
        if part:
            uid, _, name = part.partition(':')
            users[int(uid)] = name or uid
    return users


MODEL = os.environ.get('MODEL', 'claude-sonnet-5-5')
EFFORT = os.environ.get('EFFORT', 'medium')
DAILY_BUDGET = float(os.environ.get('DAILY_BUDGET_USD', '1.00'))
MAX_ROUNDS = int(os.environ.get('MAX_TOOL_ROUNDS', '12'))
MAX_TOKENS = 16000
# At most this many questions talk to the model at once; others wait TURN_WAIT s, then get "busy".
TURNS = threading.BoundedSemaphore(int(os.environ.get('MAX_CONCURRENT_TURNS', '4')))
TURN_WAIT = 10
IDLE_RESET = int(os.environ.get('IDLE_RESET_MINUTES', '30')) * 60
CONTEXT_RESET = int(os.environ.get('CONTEXT_RESET_TOKENS', '80000'))
PROPOSAL_TTL = 3600
DATA = os.environ.get('DATA_DIR', '/data')
HEARTBEAT = '/tmp/heartbeat'
FALLBACKS = os.environ.get('FALLBACKS', 'default')  # "" to turn off server-side fallback
ALLOW_CHANGES = env_bool('ALLOWLIST_CHANGES', '1')  # 0 = never propose Pi-hole changes
NOTIFY_OTHERS = env_bool('NOTIFY_OTHERS', '1')     # FYI other users about applied changes
NOTES_FILE = os.environ.get('NETWORK_NOTES_FILE', '/config/network.md')
HEALTH_WATCH = watch.parse_watch(os.environ.get('HEALTH_WATCH', ''))
HEALTH_ALERT_MINUTES = int(os.environ.get('HEALTH_ALERT_MINUTES', '60'))
# Telegram ids that get health-watch messages ("123456789,..."); empty = every allowed user.
HEALTH_ALERT_USERS = [int(x) for x in os.environ.get('HEALTH_ALERT_USERS', '').replace(' ', '').split(',') if x]

USERS = parse_users(os.environ.get('TELEGRAM_ALLOWED_USERS', ''))

# USD per million tokens: input, output. Cache writes 1.25x input, reads ~0.05x input.
# Estimates for the daily cap only; the Anthropic Console has the real bill.
PRICES = {'claude-opus-5-5': (4.0, 20.0), 'claude-sonnet-5-5': (2.0, 10.0),
          'claude-haiku-5-5': (0.10, 0.50)}


def network_notes():
    text = os.environ.get('NETWORK_NOTES', '').strip()
    if os.path.isfile(NOTES_FILE):
        with open(NOTES_FILE) as f:
            text = (text + '\n' + f.read()).strip()
    return text


def build_system_prompt(users, notes, lan_dns, services_on, containers_on, allow_changes):
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'system_prompt.md')) as f:
        s = f.read()
    names = ', '.join(sorted(set(users.values()))) or 'the people the owner allowed'
    reads = ['dns_lookup (Pi-hole vs ' + ('the LAN resolver vs ' if lan_dns else '') + 'a public resolver)',
             'why_blocked (which list entry blocks a domain, plus its recent queries)',
             'recent_queries (what was blocked lately, optionally for one device)',
             'list_devices (map "my phone" to an IP/name)', 'pihole_status', 'list_allowlist',
             'website_check (does the site answer from here, bypassing Pi-hole)']
    if services_on:
        reads.insert(0, 'service_status (are the self-hosted services up)')
    if containers_on:
        reads.insert(1 if services_on else 0, 'container_status (state and health of the containers)')
    svc = ''
    if services_on or containers_on:
        svc = ('- This server also watches the household\'s self-hosted services. You can check them '
               'read-only; you can\'t restart anything. If something is down, say what is down and that '
               'whoever runs the server needs to look at it.\n'
               '- Read check results carefully. "up": false with a timeout or "no response" means the '
               'check got no answer, which is not the same as the service being down: say exactly that'
               + (', and look at container_status' if containers_on else '') + ' before calling anything '
               'down. Call a service down only when its container isn\'t running, its health check is '
               'failing, or both its direct and proxy checks fail.')
    lan = ('- Besides Pi-hole there is an unfiltered resolver on the LAN (often the router). If devices '
           'are also handed that resolver as a second DNS server, some queries skip Pi-hole, so a blocked '
           'domain can work intermittently.') if lan_dns else ''
    if allow_changes:
        fix = 'propose an allowlist fix that the person approves with a tap'
        write = ('One write tool: propose_allowlist_change. It does NOT change anything. It shows the person '
                 'a proposal with Allow / Cancel buttons, and only their tap applies it. Never claim a '
                 'change was made unless a later message tells you it was approved. To remove an allow '
                 'entry (undo an old fix), use the same tool with action "remove".')
    else:
        fix = 'say which allowlist entry would fix it'
        write = ('You cannot change Pi-hole. When an allowlist entry would fix something, name the exact '
                 'entry (and whether it should be exact or a wildcard) so whoever runs Pi-hole can add it.')
    notes = f'\n## What the owner says about this network\n\n{notes}\n' if notes else ''
    for k, v in {'USERS': names, 'FIX': fix, 'LAN_DNS': lan, 'SERVICES': svc, 'NOTES': notes,
                 'READ_TOOLS': ', '.join(reads), 'WRITE_TOOLS': write}.items():
        s = s.replace('{{' + k + '}}', v)
    return re.sub(r'\n{3,}', '\n\n', s)


logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
log = logging.getLogger('network-doctor')


class Redact(logging.Filter):
    """Keep the Telegram token out of every log line (it is part of the API URL)."""
    def __init__(self, secret_value):
        super().__init__()
        self.s = secret_value

    def filter(self, record):
        msg = record.getMessage()
        if self.s and self.s in msg:
            record.msg, record.args = msg.replace(self.s, '<telegram-token>'), ()
        return True


# ---------------------------------------------------------------- Telegram

class Telegram:
    def __init__(self, token):
        self.base = f'https://api.telegram.org/bot{token}/'

    def call(self, method, http_timeout=20, **params):
        req = urllib.request.Request(self.base + method, data=json.dumps(params).encode(),
                                     headers={'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(req, timeout=http_timeout) as r:
                body = json.loads(r.read())
        except urllib.error.HTTPError as e:
            body = json.loads(e.read() or b'{}')
            raise RuntimeError(f'Telegram {method}: {e.code} {body.get("description")}') from None
        except (urllib.error.URLError, OSError) as e:
            raise RuntimeError(f'Telegram {method}: {type(e).__name__} {getattr(e, "reason", e)}') from None
        if not body.get('ok'):
            raise RuntimeError(f'Telegram {method}: {body.get("description")}')
        return body['result']

    def send(self, chat_id, text, buttons=None):
        msg = None
        chunks = [text[i:i + 4000] for i in range(0, len(text), 4000)] or ['(empty)']
        for i, chunk in enumerate(chunks):
            params = {'chat_id': chat_id, 'text': chunk, 'disable_web_page_preview': True}
            if buttons and i == len(chunks) - 1:
                params['reply_markup'] = {'inline_keyboard': buttons}
            msg = self.call('sendMessage', **params)
        return msg

    def edit(self, chat_id, message_id, text, buttons=None):
        params = {'chat_id': chat_id, 'message_id': message_id, 'text': text[:4000],
                  'disable_web_page_preview': True,
                  'reply_markup': {'inline_keyboard': buttons or []}}
        try:
            self.call('editMessageText', **params)
        except RuntimeError as e:
            log.warning('edit failed: %s', e)


class Typing:
    """Show "typing..." until the block ends (Telegram drops it after ~5 s)."""
    def __init__(self, tg, chat_id):
        self.tg, self.chat_id, self.stop = tg, chat_id, threading.Event()

    def __enter__(self):
        def loop():
            while not self.stop.is_set():
                try:
                    self.tg.call('sendChatAction', chat_id=self.chat_id, action='typing')
                except RuntimeError:
                    pass
                self.stop.wait(4.5)
        threading.Thread(target=loop, daemon=True).start()

    def __exit__(self, *a):
        self.stop.set()


LABELS = {
    'dns_lookup': lambda a: f"Looking up {a.get('name')} on Pi-hole and other resolvers",
    'why_blocked': lambda a: f"Checking Pi-hole's lists for {a.get('domain')}",
    'recent_queries': lambda a: 'Reading recent Pi-hole ' + ('blocks' if a.get('only_blocked', True) else 'lookups')
                                + (f" for {a['client']}" if a.get('client') else '')
                                + (f" matching {a['domain_contains']}" if a.get('domain_contains') else ''),
    'list_devices': lambda a: 'Listing devices on the network',
    'pihole_status': lambda a: 'Checking Pi-hole status',
    'list_allowlist': lambda a: 'Reading the allowlist',
    'website_check': lambda a: f"Testing {a.get('url')} from here, bypassing Pi-hole",
    'service_status': lambda a: f"Checking {a['service']}" if a.get('service') else 'Checking all home services',
    'container_status': lambda a: f"Checking containers ({a['name']})" if a.get('name') else 'Checking all containers',
    'propose_allowlist_change': lambda a: f"Preparing an allowlist change for {a.get('domain')}",
}


class Progress:
    """One status message per question: posted at once ("On it"), then edited as Claude
    states its plan, runs each check, and notes findings. The answer comes as a new message."""
    MARK = {'run': '⏳', 'ok': '✓', 'err': '⚠️'}

    def __init__(self, tg, chat_id):
        self.tg, self.chat_id, self.lock = tg, chat_id, threading.Lock()
        self.plan, self.lines, self.footer, self.shown, self.t0 = None, [], None, None, time.time()
        self.mid, self.used = None, False
        try:
            self.mid = tg.send(chat_id, '🔎 On it…')['message_id']
            self.shown = '🔎 On it…'
        except RuntimeError as e:
            log.warning('progress message failed: %s', e)

    def _flush(self):
        text = '🔎 ' + (self.plan or 'On it…')
        for kind, label in self.lines:
            text += '\n' + (f'💬 {label}' if kind == 'note' else f'{self.MARK[kind]} {label}')
        if self.footer:
            text += '\n' + self.footer
        if self.mid and text != self.shown:
            self.shown = text
            self.tg.edit(self.chat_id, self.mid, text)

    def say(self, text):
        """Claude's own words between tool calls: the first becomes the plan."""
        text = ' '.join(text.split())
        if not text:
            return
        with self.lock:
            if self.plan is None:
                self.plan = text[:400]
            else:
                self.lines.append(['note', text[:400]])
            self._flush()

    def start(self, name, args):
        try:
            label = LABELS[name](args)
        except Exception:
            label = name
        with self.lock:
            self.lines.append(['run', label[:120]])
            self._flush()
            return len(self.lines) - 1

    def finish(self, i, ok):
        with self.lock:
            self.lines[i][0] = 'ok' if ok else 'err'
            self._flush()

    def done(self, failed=False):
        with self.lock:
            if not self.used and not failed and self.mid:
                try:  # a plain chat answer needs no status message
                    self.tg.call('deleteMessage', chat_id=self.chat_id, message_id=self.mid)
                    return
                except RuntimeError:
                    pass
            secs = round(time.time() - self.t0)
            self.footer = (f'⚠️ Stopped after {secs} s' if failed else f'✅ Done in {secs} s, answer below')
            self._flush()


# ---------------------------------------------------------------- spend + audit

BUDGET_USED_UP = (f'The daily API budget (${DAILY_BUDGET:.2f}) is used up, or held by questions '
                  'still running. It resets at midnight.')


class Ledger:
    """Today's spend. Each model request first reserves its worst case (reserve), which fails
    once spent + reserved reach the cap, and settles to the real cost when it ends (add or
    release). So concurrent requests can overshoot the cap by at most one request."""
    def __init__(self, clock=datetime.date.today):
        self.lock, self.clock = threading.Lock(), clock
        self.path = os.path.join(DATA, 'usage.jsonl')
        self.today, self.spent, self.reserved = self._day(), 0.0, 0.0
        try:
            with open(self.path) as f:
                for line in f:
                    r = json.loads(line)
                    if r.get('day') == self.today:
                        self.spent += r.get('usd', 0)
        except FileNotFoundError:
            pass

    def _day(self):
        return self.clock().isoformat()

    def _roll(self):  # call with the lock held
        if self._day() != self.today:
            self.today, self.spent, self.reserved = self._day(), 0.0, 0.0

    def remaining(self):
        with self.lock:
            self._roll()
            return DAILY_BUDGET - self.spent - self.reserved

    def reserve(self, input_tokens):
        """Hold the worst case for one request: all input written to cache, max_tokens out.
        Returns the amount held, or None if the budget is used up."""
        pin, pout = PRICES.get(MODEL, PRICES['claude-opus-5-5'])
        est = (input_tokens * pin * 1.25 + MAX_TOKENS * pout) / 1e6
        with self.lock:
            self._roll()
            if DAILY_BUDGET - self.spent - self.reserved <= 0:
                return None
            self.reserved += est
            return est

    def release(self, held):
        with self.lock:
            self.reserved = max(0.0, self.reserved - held)  # 0 after a day rollover

    def add(self, user, usage, held=0.0):
        pin, pout = PRICES.get(MODEL, PRICES['claude-opus-5-5'])
        u = {k: getattr(usage, k, 0) or 0 for k in
             ('input_tokens', 'output_tokens', 'cache_creation_input_tokens', 'cache_read_input_tokens')}
        usd = (u['input_tokens'] * pin + u['cache_creation_input_tokens'] * pin * 1.25
               + u['cache_read_input_tokens'] * pin * 0.05 + u['output_tokens'] * pout) / 1e6
        with self.lock:
            self._roll()
            self.reserved = max(0.0, self.reserved - held)
            self.spent += usd
            rec = {'ts': time.time(), 'day': self.today, 'user': user, 'model': MODEL,
                   'usd': round(usd, 5), **u}
            with open(self.path, 'a') as f:
                f.write(json.dumps(rec) + '\n')
        return usd


def audit(**rec):
    rec = {'ts': datetime.datetime.now().astimezone().isoformat(timespec='seconds'), **rec}
    with open(os.path.join(DATA, 'audit.jsonl'), 'a') as f:
        f.write(json.dumps(rec) + '\n')
    log.info('AUDIT %s', rec)


# ---------------------------------------------------------------- Claude tools

def schema(props, required=()):
    return {'type': 'object', 'properties': props, 'required': list(required),
            'additionalProperties': False}


TOOL_DEFS = [
    {'name': 'dns_lookup',
     'description': 'Resolve a name side by side through Pi-hole, LAN_DNS_PLACEHOLDER'
                    'a public resolver. Shows answers, rcode, '
                    'extended DNS errors and whether Pi-hole\'s answer looks blocked.',
     'input_schema': schema({'name': {'type': 'string', 'description': 'Domain name, e.g. api.example.com'},
                             'record_type': {'type': 'string', 'enum': ['A', 'AAAA', 'CNAME', 'HTTPS', 'TXT', 'MX', 'NS'],
                                             'description': 'Default A'}}, ['name'])},
    {'name': 'why_blocked',
     'description': 'For one domain: the Pi-hole allow/deny entries and blocklist (gravity) '
                    'entries that match it, plus its queries in the last 24 hours with status.',
     'input_schema': schema({'domain': {'type': 'string'}}, ['domain'])},
    {'name': 'recent_queries',
     'description': 'Recent Pi-hole queries grouped by domain and status, newest first. By '
                    'default only blocked ones. Filter by device (IP or Pi-hole client name) '
                    'and/or a substring of the domain.',
     'input_schema': schema({
         'minutes': {'type': 'integer', 'description': 'Look-back window, 1 to 1440. Default 15.'},
         'client': {'type': 'string', 'description': 'Device IP or name from list_devices'},
         'domain_contains': {'type': 'string', 'description': 'e.g. "target" or "target.com"'},
         'only_blocked': {'type': 'boolean', 'description': 'Default true'},
         'limit': {'type': 'integer', 'description': 'Max domains returned, default 60'}})},
    {'name': 'list_devices',
     'description': 'Devices Pi-hole has seen: names, IPs, vendor, last query time. Use it to '
                    'work out which device is "my phone" or "the TV".',
     'input_schema': schema({})},
    {'name': 'pihole_status',
     'description': 'Is Pi-hole blocking enabled, how much it blocked today, when the '
                    'blocklists were last updated.',
     'input_schema': schema({})},
    {'name': 'list_allowlist',
     'description': 'Every Pi-hole allowlist entry (exact and wildcard/regex) with its comment.',
     'input_schema': schema({})},
    {'name': 'website_check',
     'description': 'Connect to a public website from this server and read its first HTTP '
                    'response. Resolves through public DNS, so Pi-hole is bypassed: tells you '
                    'whether the site itself is up. Public hosts only.',
     'input_schema': schema({'url': {'type': 'string', 'description': 'https://example.com/path or example.com'}}, ['url'])},
    {'name': 'service_status',
     'description': 'Is a self-hosted service up right now? Checks each configured service '
                    'directly and through the reverse proxy (with certificate check), plus its '
                    'containers and this host\'s load/memory. Services: SERVICE_NAMES. Leave '
                    'service empty to check all of them.',
     'input_schema': schema({'service': {'type': 'string', 'description': 'a service name; empty for all'}})},
    {'name': 'container_status',
     'description': 'Docker containers on this host: state, uptime, health check, restart count, '
                    'last exit code, out-of-memory kills. Read-only snapshot, refreshed every 30 s. '
                    'Filter by container or compose project name.',
     'input_schema': schema({'name': {'type': 'string', 'description': 'a container or compose project name; empty for all'}})},
    {'name': 'propose_allowlist_change',
     'description': 'Show the person a proposed Pi-hole allowlist change with Allow / Cancel '
                    'buttons. Nothing changes unless they tap Allow. action "add" allows a '
                    'domain; "remove" deletes an existing allow entry. wildcard=true covers '
                    'the domain and all its subdomains.',
     'input_schema': schema({
         'action': {'type': 'string', 'enum': ['add', 'remove']},
         'domain': {'type': 'string'},
         'wildcard': {'type': 'boolean'},
         'reason': {'type': 'string', 'description': 'One short sentence, shown to the person and stored in the Pi-hole comment'}},
         ['action', 'domain', 'wildcard', 'reason'])},
]

READ_TOOLS = {
    'dns_lookup': lambda a: tools.dns_lookup(a['name'], a.get('record_type', 'A')),
    'why_blocked': lambda a: tools.why_blocked(a['domain']),
    'recent_queries': lambda a: tools.recent_queries(
        a.get('minutes', 15), a.get('client'), a.get('domain_contains'),
        a.get('only_blocked', True), a.get('limit', 60)),
    'list_devices': lambda a: tools.list_devices(),
    'pihole_status': lambda a: tools.pihole_status(),
    'list_allowlist': lambda a: tools.list_allowlist(),
    'website_check': lambda a: tools.http_check(a['url']),
    'service_status': lambda a: services.service_status(a.get('service')),
    'container_status': lambda a: services.container_status(a.get('name')),
}


def active_tools(lan_dns, services_on, containers_on, allow_changes):
    """The tool list for this setup: integrations that aren't configured aren't offered."""
    out = []
    for t in TOOL_DEFS:
        n = t['name']
        if (n == 'service_status' and not services_on) or (n == 'container_status' and not containers_on) \
                or (n == 'propose_allowlist_change' and not allow_changes):
            continue
        t = dict(t)
        t['description'] = t['description'].replace(
            'LAN_DNS_PLACEHOLDER', 'an unfiltered LAN resolver (usually the router) and ' if lan_dns else 'and '
        ).replace('SERVICE_NAMES', ', '.join(services.catalog()['services']) if services_on else '')
        out.append(t)
    out[-1] = {**out[-1], 'cache_control': {'type': 'ephemeral'}}  # caches tools + system prompt
    return out


# ---------------------------------------------------------------- bot state

class Conversation:
    def __init__(self):
        self.messages, self.notes = [], []
        self.last, self.context_tokens = 0.0, 0
        self.lock = threading.Lock()

    def stale(self):
        return (time.time() - self.last > IDLE_RESET) or self.context_tokens > CONTEXT_RESET


class Bot:
    def __init__(self):
        self.tg = Telegram(secret('TELEGRAM_BOT_TOKEN'))
        self.claude = anthropic.Anthropic(api_key=secret('ANTHROPIC_API_KEY'), max_retries=3,
                                          timeout=180)
        tools.configure(secret('PIHOLE_PASSWORD', required=False))
        try:
            lan = bool(tools.lan_dns())
        except OSError as e:
            sys.exit(f'network-doctor: LAN_DNS could not be resolved: {e}')
        svc_on, ctr_on = services.services_enabled(), services.containers_enabled()
        self.system = build_system_prompt(USERS, network_notes(), lan, svc_on, ctr_on, ALLOW_CHANGES)
        self.tools = active_tools(lan, svc_on, ctr_on, ALLOW_CHANGES)
        log.info('tools: %s', ', '.join(t['name'] for t in self.tools))
        self.ledger = Ledger()
        self.convs = {}
        self.proposals = {}
        self.plock = threading.Lock()
        self.next_id = int(time.time()) % 100000
        self.ignored = {}

    # ---- conversation with Claude

    def ask_claude(self, conv, who, text, progress=None):
        if conv.stale():
            conv.messages, conv.context_tokens = [], 0
        note = ''
        if conv.notes:
            note = ' '.join(conv.notes) + '\n'
            conv.notes = []
        now = datetime.datetime.now().strftime('%a %Y-%m-%d %H:%M')
        conv.messages.append({'role': 'user', 'content': [
            {'type': 'text', 'text': f'[{now}, from {who}]\n{note}{text}'}]})
        conv.last = time.time()
        extra = {}
        if FALLBACKS and not MODEL.startswith('claude-haiku'):  # Haiku has no server-side fallback
            extra = {'betas': ['server-side-fallback-2026-07-01'], 'fallbacks': FALLBACKS}

        for round_no in range(MAX_ROUNDS + 1):
            # ~3 characters per token, on the generous side
            size = len(self.system) + len(json.dumps([self.tools, conv.messages], default=str))
            held = self.ledger.reserve(size // 3)
            if held is None:
                conv.messages, conv.context_tokens = [], 0
                return BUDGET_USED_UP
            try:
                resp = self.claude.beta.messages.create(
                    model=MODEL, max_tokens=MAX_TOKENS, system=self.system, tools=self.tools,
                    messages=conv.messages, output_config={'effort': EFFORT},
                    cache_control={'type': 'ephemeral'}, **extra)
            except BaseException:
                self.ledger.release(held)
                raise
            usd = self.ledger.add(who, resp.usage, held)
            u = resp.usage
            conv.context_tokens = (u.input_tokens or 0) + (u.cache_read_input_tokens or 0) + \
                (u.cache_creation_input_tokens or 0)
            log.info('claude %s round=%d stop=%s in=%s cache_r=%s cache_w=%s out=%s $%.4f', who,
                     round_no, resp.stop_reason, u.input_tokens, u.cache_read_input_tokens,
                     u.cache_creation_input_tokens, u.output_tokens, usd)
            conv.messages.append({'role': 'assistant', 'content': resp.content})

            if resp.stop_reason == 'refusal':
                conv.messages, conv.context_tokens = [], 0
                return 'Claude declined to answer that one. Try rephrasing it.'
            if resp.stop_reason == 'pause_turn':
                continue
            calls = [b for b in resp.content if b.type == 'tool_use']
            said = '\n\n'.join(b.text for b in resp.content if b.type == 'text').strip()
            if resp.stop_reason != 'tool_use' or not calls:
                log.info('reply to %s (%d chars): %s', who, len(said), said[:300].replace('\n', ' '))
                return said or '(no answer)'
            if progress:
                progress.used = True
            if progress and said:
                progress.say(said)

            def one(c):
                if round_no >= MAX_ROUNDS:
                    return 'Tool budget for this question is used up. Answer now with what you know.', True
                i = progress.start(c.name, c.input) if progress else None
                content, err = self.run_tool(conv, who, c.name, c.input)
                if progress:
                    progress.finish(i, not err)
                return content, err

            # Read-only checks run side by side; a proposal (it posts buttons) runs alone after.
            reads = [c for c in calls if c.name != 'propose_allowlist_change']
            with ThreadPoolExecutor(max(1, len(reads))) as pool:
                done = dict(zip([c.id for c in reads], pool.map(one, reads)))
            for c in calls:
                if c.id not in done:
                    done[c.id] = one(c)
            results = [{'type': 'tool_result', 'tool_use_id': c.id, 'content': done[c.id][0],
                        'is_error': done[c.id][1]} for c in calls]
            conv.messages.append({'role': 'user', 'content': results})

        conv.messages, conv.context_tokens = [], 0
        return 'I ran out of steps on that one. Ask again, maybe more specifically.'

    def run_tool(self, conv, who, name, args):
        log.info('tool %s %s', name, json.dumps(args)[:300])
        try:
            if name == 'propose_allowlist_change':
                if not ALLOW_CHANGES:
                    return 'allowlist changes are turned off (ALLOWLIST_CHANGES=0)', True
                return self.propose(conv, who, args), False
            fn = READ_TOOLS.get(name)
            if not fn:
                return f'unknown tool {name}', True
            t0 = time.monotonic()
            out = json.dumps(fn(args), default=str)
            log.info('tool %s took %.1fs -> %s', name, time.monotonic() - t0, out[:400])
            return out[:20000], False
        except tools.ToolError as e:
            log.info('tool %s error: %s', name, e)
            return str(e), True
        except (KeyError, TypeError, ValueError) as e:
            return f'bad arguments: {e}', True
        except Exception as e:  # keep the conversation alive
            log.exception('tool %s failed', name)
            return f'tool failed: {type(e).__name__}: {e}', True

    # ---- proposals

    def propose(self, conv, who, a):
        action = a['action']
        if action not in ('add', 'remove'):
            raise tools.ToolError('action must be add or remove')
        wild = bool(a.get('wildcard')) or str(a['domain']).strip().startswith('*.')
        domain = tools.clean_domain(a['domain'], wild)
        reason = re.sub(r'\s+', ' ', str(a.get('reason', ''))).strip()[:150]
        if not reason:
            raise tools.ToolError('reason is required')
        existing = tools.find_allow_entry(domain, wild)
        if action == 'add' and existing:
            return f'Already on the allowlist ({existing.get("kind")}, comment: {existing.get("comment")}). Nothing to propose.'
        if action == 'remove' and not existing:
            return 'No such allow entry (check exact vs wildcard with list_allowlist).'
        scope = f'{domain} and all its subdomains' if wild else f'{domain} (this exact name only)'
        verb = 'Allow' if action == 'add' else 'Remove from allowlist'
        with self.plock:
            self.next_id += 1
            pid = str(self.next_id)
            p = {'id': pid, 'action': action, 'domain': domain, 'wild': wild, 'reason': reason,
                 'proposed_for': who, 'created': time.time(), 'state': 'pending',
                 'conv': conv, 'old_comment': (existing or {}).get('comment')}
            self.proposals[pid] = p
        text = (f'Proposed change #{pid}\n{verb}: {scope}\nWhy: {reason}\n\n'
                + ('This unblocks it for every device in the house.' if action == 'add'
                   else 'Pi-hole will block it again if it is on the blocklist.'))
        buttons = [[{'text': '✅ ' + ('Allow' if action == 'add' else 'Remove'), 'callback_data': f'ok:{pid}'},
                    {'text': '✖️ Cancel', 'callback_data': f'no:{pid}'}]]
        p['chat_id'] = conv.chat_id
        p['text'] = text
        msg = self.tg.send(conv.chat_id, text, buttons)
        p['message_id'] = msg['message_id']
        return (f'Proposal #{pid} is now shown to {who} with Allow / Cancel buttons. Nothing has '
                'changed yet. In your reply, tell them to tap Allow if they want it; you will be told '
                'the outcome in a later message.')

    def apply(self, p, who):
        domain, wild = p['domain'], p['wild']
        if p['action'] == 'add':
            comment = re.sub(r'[^a-zA-Z0-9_#:/.,\- ]', ' ', f'network-doctor: {who}: {p["reason"]}')[:200]
            entry = tools.allowlist_add(domain, wild, comment)
        else:
            entry = tools.allowlist_remove(domain, wild)
        audit(user=who, action=p['action'], domain=domain, wildcard=wild, entry=entry,
              reason=p['reason'], proposal=p['id'])
        return entry

    def undo(self, p, who):
        domain, wild = p['domain'], p['wild']
        if p['action'] == 'add':
            entry = tools.allowlist_remove(domain, wild)
            action = 'undo-add (removed)'
        else:
            entry = tools.allowlist_add(domain, wild, p.get('old_comment') or f'network-doctor: {who}: restored')
            action = 'undo-remove (re-added)'
        audit(user=who, action=action, domain=domain, wildcard=wild, entry=entry, proposal=p['id'])

    def on_callback(self, cq):
        uid = cq['from']['id']
        who = USERS.get(uid)
        answer = lambda t: self.tg.call('answerCallbackQuery', callback_query_id=cq['id'], text=t)
        if not who:
            return answer('Not allowed.')
        kind, _, pid = (cq.get('data') or '').partition(':')
        with self.plock:
            p = self.proposals.get(pid)
            if not p:
                return answer('That proposal has expired (the bot restarted). Ask again.')
            if kind in ('ok', 'no') and p['state'] != 'pending':
                return answer(f'Already {p["state"]}.')
            if kind == 'ok' and time.time() - p['created'] > PROPOSAL_TTL:
                p['state'] = 'expired'
                self.tg.edit(p['chat_id'], p['message_id'], p['text'] + '\n\n⌛ Expired. Ask again.')
                return answer('Expired.')
            if kind == 'undo' and p['state'] != 'applied':
                return answer('Nothing to undo.')
            p['state'] = {'ok': 'applying', 'no': 'cancelled', 'undo': 'undoing'}.get(kind, p['state'])
        when = datetime.datetime.now().strftime('%H:%M')
        conv = p['conv']
        if kind == 'no':
            self.tg.edit(p['chat_id'], p['message_id'], p['text'] + f'\n\n✖️ Cancelled by {who} at {when}.')
            conv.notes.append(f'(Proposal #{pid} was cancelled by {who}.)')
            return answer('Cancelled.')
        try:
            if kind == 'ok':
                self.apply(p, who)
                p['state'] = 'applied'
                self.tg.edit(p['chat_id'], p['message_id'],
                             p['text'] + f'\n\n✅ Done, approved by {who} at {when}. Give devices a minute '
                             '(or toggle Wi-Fi) to pick it up.',
                             [[{'text': '↩️ Undo', 'callback_data': f'undo:{pid}'}]])
                conv.notes.append(f'(Proposal #{pid} was approved by {who} and applied.)')
                self.fyi(uid, f'FYI: {who} approved a Pi-hole change. '
                         f'{"Allowed" if p["action"] == "add" else "Removed from allowlist"}: '
                         f'{p["domain"]}{" and subdomains" if p["wild"] else ""}. Why: {p["reason"]}')
                return answer('Done.')
            if kind == 'undo':
                self.undo(p, who)
                p['state'] = 'undone'
                self.tg.edit(p['chat_id'], p['message_id'], p['text'] + f'\n\n↩️ Undone by {who} at {when}.')
                conv.notes.append(f'(Proposal #{pid} was applied and then undone by {who}.)')
                self.fyi(uid, f'FYI: {who} undid Pi-hole change #{pid} ({p["domain"]}).')
                return answer('Undone.')
        except Exception as e:
            log.exception('apply failed')
            p['state'] = 'pending' if kind == 'ok' else 'applied'
            return answer(f'Failed: {str(e)[:150]}')
        return answer('?')

    def fyi(self, except_uid, text):
        for uid in USERS:
            if uid != except_uid and NOTIFY_OTHERS:
                try:
                    self.tg.send(uid, text)
                except RuntimeError as e:
                    log.warning('fyi to %s failed: %s', uid, e)

    # ---- health watch: one message when a watched service stays unhealthy, one on recovery

    def health_alert(self, text):
        for uid in HEALTH_ALERT_USERS or list(USERS):
            try:
                self.tg.send(uid, text)
            except RuntimeError as e:
                log.warning('health alert to %s failed: %s', uid, e)
        log.info('health alert sent: %s', text[:200].replace('\n', ' '))

    # ---- messages

    def on_message(self, m):
        uid = (m.get('from') or {}).get('id')
        chat = m.get('chat') or {}
        who = USERS.get(uid)
        if not who or chat.get('type') != 'private':
            if time.time() - self.ignored.get(uid, 0) > 3600:
                self.ignored[uid] = time.time()
                f = m.get('from') or {}
                log.warning('IGNORED message from user id=%s name=%r username=%r chat_type=%s '
                            '(add the id to TELEGRAM_ALLOWED_USERS to let them in)', uid, f.get('first_name'),
                            f.get('username'), chat.get('type'))
            return
        text = (m.get('text') or '').strip()
        chat_id = chat['id']
        if not text:
            return self.tg.send(chat_id, 'I can only read text messages.')
        if text in ('/start', '/help'):
            return self.tg.send(chat_id, (
                f'Hi {who}! Tell me what isn\'t working, like "the shopping app won\'t load on my '
                'phone" or "is the network blocking example.com?". I check the Pi-hole and the '
                'network, and if the Pi-hole is the problem I '
                + ('can propose an allowlist fix for you to approve.' if ALLOW_CHANGES else 'say which allowlist entry would fix it.')
                + (' I can also check whether the home services are up.' if any(t['name'] == 'service_status' for t in self.tools) else '')
                + '\n\n/new starts a fresh conversation\n/usage shows today\'s API spend'))
        if text == '/usage':
            left = self.ledger.remaining()
            return self.tg.send(chat_id, f'Today: about ${DAILY_BUDGET - left:.2f} of the '
                                         f'${DAILY_BUDGET:.2f} daily cap ({MODEL}, effort {EFFORT}).')
        conv = self.convs.setdefault(chat_id, Conversation())
        conv.chat_id = chat_id
        if text == '/new':
            with conv.lock:
                conv.messages, conv.context_tokens, conv.notes = [], 0, []
            return self.tg.send(chat_id, 'Fresh start. What\'s up?')
        if self.ledger.remaining() <= 0:
            return self.tg.send(chat_id, BUDGET_USED_UP)
        with conv.lock:
            if not TURNS.acquire(timeout=TURN_WAIT):
                return self.tg.send(chat_id, 'I\'m busy with other questions. Try again in a minute.')
            try:
                with Typing(self.tg, chat_id):
                    progress = Progress(self.tg, chat_id)
                    failed = False
                    try:
                        reply = self.ask_claude(conv, who, text, progress)
                    except anthropic.APIStatusError as e:
                        log.error('Claude API error %s: %s', e.status_code, e.message)
                        conv.messages, conv.context_tokens, failed = [], 0, True
                        reply = f'The Claude API returned an error ({e.status_code}): {str(e.message)[:300]}'
                    except anthropic.APIConnectionError as e:
                        log.error('Claude API unreachable: %s', e)
                        conv.messages, conv.context_tokens, failed = [], 0, True
                        reply = 'I could not reach the Claude API. Is the internet up?'
                    progress.done(failed)
            finally:
                TURNS.release()
        self.tg.send(chat_id, reply)

    def handle(self, upd):
        try:
            if 'callback_query' in upd:
                self.on_callback(upd['callback_query'])
            elif 'message' in upd:
                self.on_message(upd['message'])
        except Exception:
            log.exception('update %s failed', upd.get('update_id'))

    def run(self):
        if HEALTH_WATCH:
            threading.Thread(target=watch.run, daemon=True, name='health-watch', args=(
                HEALTH_WATCH, HEALTH_ALERT_MINUTES, self.health_alert,
                os.path.join(DATA, 'health_watch.json'))).start()
        me = self.tg.call('getMe')
        log.info('running as @%s; model %s effort %s; budget $%.2f/day; allowed users: %s',
                 me.get('username'), MODEL, EFFORT, DAILY_BUDGET,
                 ', '.join(USERS.values()) or 'NONE (enrollment: IDs of senders get logged)')
        try:
            st = tools.pihole_status()
            log.info('Pi-hole API OK at %s: blocking %s, %s domains on blocklists',
                     tools.PIHOLE_API, st.get('blocking'), st.get('domains_on_blocklists'))
        except tools.ToolError as e:
            log.warning('Pi-hole API check failed: %s', e)
        self.tg.call('setMyCommands', commands=[
            {'command': 'new', 'description': 'Start a fresh conversation'},
            {'command': 'usage', 'description': "Today's API spend"},
            {'command': 'help', 'description': 'What I can do'}])
        offset = None
        while True:
            open(HEARTBEAT, 'w').close()
            try:
                params = {'timeout': 50, 'allowed_updates': ['message', 'callback_query']}
                if offset:
                    params['offset'] = offset
                updates = self.tg.call('getUpdates', http_timeout=70, **params)
            except RuntimeError as e:
                log.warning('%s', e)
                time.sleep(5)
                continue
            for upd in updates:
                offset = upd['update_id'] + 1
                threading.Thread(target=self.handle, args=(upd,), daemon=True).start()
            self.expire()

    def expire(self):
        now = time.time()
        with self.plock:
            for pid, p in list(self.proposals.items()):
                if now - p['created'] > 7 * 86400:  # keep a week for Undo
                    del self.proposals[pid]


def main():
    token = secret('TELEGRAM_BOT_TOKEN')
    for h in logging.getLogger().handlers:
        h.addFilter(Redact(token))
    os.makedirs(DATA, exist_ok=True)
    Bot().run()


if __name__ == '__main__':
    main()
