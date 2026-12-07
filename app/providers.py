"""Model providers behind one small interface.

The rest of the app speaks only the neutral types below: a conversation is a list of plain
dicts, a model call returns a Turn, and every failure is a ProviderError. Each adapter turns
that into one vendor's API and back. Tool execution, approval, budgets and policy stay in the
app; an adapter only carries requests and normalizes what comes back.

Neutral messages:
  {'role': 'user', 'text': str}
  {'role': 'assistant', 'text': str, 'tool_calls': [ToolCall], 'replay': <adapter-owned>}
  {'role': 'tool_results', 'results': [ToolResult]}

'replay' is the adapter's own record of the assistant turn (for Anthropic, the content blocks
as received, which can include server tool results that must be sent back unchanged). Use
Turn.message() to append a model turn to the conversation.

This module is kept the same in plex-ratingguard and telegram-network-doctor.
"""
import dataclasses
from typing import Any

try:
    import anthropic
except ImportError:   # only needed when the anthropic provider is used
    anthropic = None


# ---------------------------------------------------------------- neutral types

@dataclasses.dataclass
class ToolDef:
    name: str
    description: str
    schema: dict
    strict: bool = False


@dataclasses.dataclass
class ToolCall:
    id: str
    name: str
    args: Any        # a dict when the model sent valid JSON; the app validates it either way


@dataclasses.dataclass
class ToolResult:
    id: str          # the ToolCall.id this answers
    content: str
    is_error: bool = False


@dataclasses.dataclass
class Search:
    """Provider-hosted web search, limited to these domains."""
    domains: list
    max_uses: int = 3


@dataclasses.dataclass
class Usage:
    """Token counts for one model attempt. Attribute names match the ledgers' records."""
    provider: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    cache_creation_input_tokens: int = 0
    cache_read_input_tokens: int = 0
    searches: int = 0


@dataclasses.dataclass
class Turn:
    text: str
    tool_calls: list
    finish: str          # 'end' | 'tool_calls' | 'max_tokens' | 'refusal' | 'pause'
    usage: Usage         # the attempt that produced this turn
    attempts: list       # every billed attempt, usage included (more than one after a fallback)
    model: str           # the model that produced this turn
    replay: Any = None

    def message(self):
        return {'role': 'assistant', 'text': self.text, 'tool_calls': self.tool_calls,
                'replay': self.replay}


FINISHES = ('end', 'tool_calls', 'max_tokens', 'refusal', 'pause')


class ProviderError(Exception):
    """A model call failed. kind: 'auth' (key rejected), 'rate' (rate limited), 'unavailable'
    (outage, timeout, connection), 'bad_request' (the request was refused as invalid)."""
    def __init__(self, kind, message, type_name=None, status_code=None):
        super().__init__(message)
        self.kind, self.type_name, self.status_code = kind, type_name or kind, status_code


@dataclasses.dataclass(frozen=True)
class Caps:
    tools: bool = True
    json_schema: bool = True
    web_search: bool = False
    search_domains: bool = False
    caching: bool = False
    effort: bool = False


# ---------------------------------------------------------------- Anthropic

_STOP = {'end_turn': 'end', 'stop_sequence': 'end', 'tool_use': 'tool_calls',
         'max_tokens': 'max_tokens', 'model_context_window_exceeded': 'max_tokens',
         'refusal': 'refusal', 'pause_turn': 'pause'}
_API_ERRORS = (anthropic.APIError,) if anthropic else ()
FALLBACK_BETA = 'server-side-fallback-2026-07-01'
WEB_SEARCH_TOOL = 'web_search_20260209'


class AnthropicProvider:
    """Claude through the Messages API. fallbacks: the server-side fallback setting ('default',
    or '' for off), used on calls that pass fallback=True; Haiku has no server-side fallback."""
    name = 'anthropic'
    caps = Caps(tools=True, json_schema=True, web_search=True, search_domains=True,
                caching=True, effort=True)

    def __init__(self, api_key, fallbacks='default', timeout=300, max_retries=3, client=None):
        if client is None:
            if anthropic is None:
                raise RuntimeError('the anthropic package is not installed')
            client = anthropic.Anthropic(api_key=api_key, max_retries=max_retries, timeout=timeout)
        self.client = client
        self.fallbacks = fallbacks

    # -- requests

    @staticmethod
    def _tools(tools, search, cache):
        out = []
        if search:
            out.append({'type': WEB_SEARCH_TOOL, 'name': 'web_search', 'max_uses': search.max_uses,
                        'allowed_domains': list(search.domains)})
        for t in tools:
            d = {'name': t.name, 'description': t.description, 'input_schema': t.schema}
            if t.strict:
                d['strict'] = True
            out.append(d)
        if cache and out:
            out[-1] = {**out[-1], 'cache_control': {'type': 'ephemeral'}}
        return out

    @staticmethod
    def _messages(messages):
        out = []
        for m in messages:
            role = m['role']
            if role == 'user':
                out.append({'role': 'user', 'content': [{'type': 'text', 'text': m['text']}]})
            elif role == 'assistant':
                content = m.get('replay')
                if content is None:   # a turn from elsewhere: rebuild it
                    content = ([{'type': 'text', 'text': m['text']}] if m.get('text') else []) + [
                        {'type': 'tool_use', 'id': c.id, 'name': c.name, 'input': c.args}
                        for c in m.get('tool_calls') or []]
                out.append({'role': 'assistant', 'content': content})
            elif role == 'tool_results':
                out.append({'role': 'user', 'content': [
                    {'type': 'tool_result', 'tool_use_id': r.id, 'content': r.content,
                     **({'is_error': True} if r.is_error else {})} for r in m['results']]})
            else:
                raise ValueError(f'unknown message role {role!r}')
        return out

    def turn(self, *, model, system, messages, tools=(), max_tokens, effort=None,
             json_schema=None, search=None, fallback=False, cache=False):
        kw = {'model': model, 'max_tokens': max_tokens, 'system': system,
              'messages': self._messages(messages)}
        t = self._tools(tools, search, cache)
        if t:
            kw['tools'] = t
        oc = {}
        if effort:
            oc['effort'] = effort
        if json_schema:
            oc['format'] = {'type': 'json_schema', 'schema': json_schema}
        if oc:
            kw['output_config'] = oc
        if cache:
            kw['cache_control'] = {'type': 'ephemeral'}
        betas = []
        if fallback and self.fallbacks and not model.startswith('claude-haiku'):
            betas.append(FALLBACK_BETA)
            kw['fallbacks'] = self.fallbacks
        try:
            if betas:
                resp = self.client.beta.messages.create(betas=betas, **kw)
            else:
                resp = self.client.messages.create(**kw)
        except _API_ERRORS as e:
            raise self.error(e) from None
        return self.normalize(resp, model)

    # -- responses

    def normalize(self, resp, requested):
        content = list(resp.content or [])
        text = '\n\n'.join(b.text for b in content if getattr(b, 'type', None) == 'text').strip()
        calls = [ToolCall(b.id, b.name, b.input) for b in content
                 if getattr(b, 'type', None) == 'tool_use']
        served = getattr(resp, 'model', None) or requested
        usage = self.usage(resp.usage, served)
        attempts = []
        for it in getattr(resp.usage, 'iterations', None) or []:
            if getattr(it, 'type', None) in ('message', 'fallback_message'):
                attempts.append(self.usage(it, getattr(it, 'model', None) or served))
        if attempts:
            attempts[-1].searches = usage.searches   # searches are reported for the served attempt
        else:
            attempts = [usage]
        finish = _STOP.get(resp.stop_reason, 'end')
        if finish == 'tool_calls' and not calls:
            finish = 'end'
        return Turn(text=text, tool_calls=calls, finish=finish, usage=usage, attempts=attempts,
                    model=served, replay=content)

    def usage(self, u, model):
        stu = getattr(u, 'server_tool_use', None)
        return Usage(self.name, model,
                     *(getattr(u, k, 0) or 0 for k in ('input_tokens', 'output_tokens',
                                                       'cache_creation_input_tokens',
                                                       'cache_read_input_tokens')),
                     searches=(getattr(stu, 'web_search_requests', 0) or 0) if stu else 0)

    @staticmethod
    def error(e):
        """An SDK error as a ProviderError. Anything else (a bug here) is not caught."""
        name, code = type(e).__name__, getattr(e, 'status_code', None)
        msg = f'{name}: {str(e)[:200]}'
        if isinstance(e, (anthropic.AuthenticationError, anthropic.PermissionDeniedError)):
            kind = 'auth'
        elif isinstance(e, anthropic.RateLimitError):
            kind = 'rate'
        elif isinstance(e, (anthropic.BadRequestError, anthropic.NotFoundError,
                            anthropic.UnprocessableEntityError)):
            kind = 'bad_request'
        else:
            kind = 'unavailable'
        return ProviderError(kind, msg, name, code)

    def probe(self, model):
        """A free auth check (Models API, no tokens)."""
        try:
            self.client.models.retrieve(model)
        except _API_ERRORS as e:
            raise self.error(e) from None

