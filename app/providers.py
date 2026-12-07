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
import ipaddress
import json
import os
import urllib.parse
from typing import Any

try:
    import anthropic
except ImportError:   # only needed when the anthropic provider is used
    anthropic = None
try:
    import openai
except ImportError:   # only needed for the openai and openai-compatible providers
    openai = None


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
        return _sdk_error(anthropic, e)

    def probe(self, model):
        """A free auth check (Models API, no tokens)."""
        try:
            self.client.models.retrieve(model)
        except _API_ERRORS as e:
            raise self.error(e) from None



def _sdk_error(sdk, e):
    """An anthropic or openai SDK error (same class names) as a ProviderError."""
    name, code = type(e).__name__, getattr(e, 'status_code', None)
    msg = f'{name}: {str(e)[:200]}'
    if isinstance(e, (sdk.AuthenticationError, sdk.PermissionDeniedError)):
        kind = 'auth'
    elif isinstance(e, sdk.RateLimitError):
        kind = 'rate'
    elif isinstance(e, (sdk.BadRequestError, sdk.NotFoundError, sdk.UnprocessableEntityError)):
        kind = 'bad_request'
    else:
        kind = 'unavailable'
    return ProviderError(kind, msg, name, code)


def _args(raw):
    """Tool-call arguments as sent: a dict when they are a JSON object, else the raw value
    (the app refuses anything but an object)."""
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return raw


def _get(obj, key, default=None):
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _dump(item):
    if isinstance(item, dict):
        return item
    if hasattr(item, 'model_dump'):
        return item.model_dump(exclude_none=True, mode='json')
    return dict(vars(item))


_OPENAI_ERRORS = (openai.APIError,) if openai else ()


# ---------------------------------------------------------------- Claude in Amazon Bedrock

class BedrockProvider(AnthropicProvider):
    """Claude in Amazon Bedrock (the bedrock-mantle Messages endpoint), with AWS credentials or
    a Bedrock API key. Same requests as the Claude API, minus what Bedrock doesn't offer:
    hosted web search, server-side fallback, and the Models API. Model ids carry an
    'anthropic.' prefix, e.g. anthropic.claude-opus-5-5."""
    name = 'bedrock'
    caps = Caps(tools=True, json_schema=True, web_search=False, search_domains=False,
                caching=True, effort=True)

    def __init__(self, region, api_key=None, access_key=None, secret_key=None,
                 session_token=None, profile=None, timeout=300, max_retries=3, client=None):
        if client is None:
            if anthropic is None:
                raise RuntimeError('the anthropic package is not installed')
            client = anthropic.AnthropicBedrockMantle(
                aws_region=region, api_key=api_key, aws_access_key=access_key,
                aws_secret_key=secret_key, aws_session_token=session_token,
                aws_profile=profile, timeout=timeout, max_retries=max_retries)
        super().__init__(None, fallbacks='', client=client)

    @staticmethod
    def model_id(model):
        """Bedrock's id for a Claude API model name: claude-opus-5-5 -> anthropic.claude-opus-5-5.
        An id that already has a prefix is left alone."""
        return 'anthropic.' + model if model.startswith('claude-') else model

    def turn(self, *, model, search=None, fallback=False, **kw):
        if search:
            raise ValueError('Bedrock has no hosted web search')
        return super().turn(model=self.model_id(model), search=None, fallback=False, **kw)

    def probe(self, model):
        """Bedrock has no Models API, and a test call would cost money: a rejected credential
        shows up on the next real call instead."""


# ---------------------------------------------------------------- OpenAI (Responses API)

class OpenAIProvider:
    """OpenAI through the Responses API: function tools, JSON-schema output, reasoning effort,
    and web search limited to domains. Requests are not stored (store=false); reasoning is
    carried between steps as encrypted content, so nothing persists at OpenAI between calls."""
    name = 'openai'
    caps = Caps(tools=True, json_schema=True, web_search=True, search_domains=True,
                caching=True, effort=True)

    def __init__(self, api_key, base_url=None, timeout=300, max_retries=3, client=None):
        if client is None:
            if openai is None:
                raise RuntimeError('the openai package is not installed')
            client = openai.OpenAI(api_key=api_key, base_url=base_url or None,
                                   timeout=timeout, max_retries=max_retries)
        self.client = client

    @staticmethod
    def _input(messages):
        out = []
        for m in messages:
            role = m['role']
            if role == 'user':
                out.append({'role': 'user', 'content': m['text']})
            elif role == 'assistant':
                if m.get('replay') is not None:
                    # Reasoning can only be sent back as encrypted content (requests aren't
                    # stored); an item without it would be looked up by id and fail.
                    out += [i for i in m['replay'] if not (
                        i.get('type') == 'reasoning' and not i.get('encrypted_content'))]
                    continue
                if m.get('text'):
                    out.append({'role': 'assistant', 'content': m['text']})
                out += [{'type': 'function_call', 'call_id': c.id, 'name': c.name,
                         'arguments': json.dumps(c.args)} for c in m.get('tool_calls') or []]
            elif role == 'tool_results':
                out += [{'type': 'function_call_output', 'call_id': r.id,
                         'output': ('Error: ' + r.content) if r.is_error else r.content}
                        for r in m['results']]
            else:
                raise ValueError(f'unknown message role {role!r}')
        return out

    def turn(self, *, model, system, messages, tools=(), max_tokens, effort=None,
             json_schema=None, search=None, fallback=False, cache=False):
        kw = {'model': model, 'instructions': system, 'input': self._input(messages),
              'max_output_tokens': max_tokens, 'store': False}
        t = [{'type': 'function', 'name': d.name, 'description': d.description,
              'parameters': d.schema, 'strict': bool(d.strict)} for d in tools]
        if search:
            t.insert(0, {'type': 'web_search', 'filters': {'allowed_domains': list(search.domains)}})
            kw['max_tool_calls'] = search.max_uses
        if t:
            kw['tools'] = t
        if effort:
            kw['reasoning'] = {'effort': effort}
            kw['include'] = ['reasoning.encrypted_content']
        if json_schema:
            kw['text'] = {'format': {'type': 'json_schema', 'name': 'answer',
                                     'schema': json_schema, 'strict': True}}
        try:
            resp = self.client.responses.create(**kw)
        except _OPENAI_ERRORS as e:
            raise _sdk_error(openai, e) from None
        return self.normalize(resp, model)

    def normalize(self, resp, requested):
        texts, calls, searches, refused = [], [], 0, False
        output = list(_get(resp, 'output') or [])
        for item in output:
            kind = _get(item, 'type')
            if kind == 'message':
                for part in _get(item, 'content') or []:
                    if _get(part, 'type') == 'output_text':
                        texts.append(_get(part, 'text') or '')
                    elif _get(part, 'type') == 'refusal':
                        refused = True
            elif kind == 'function_call':
                calls.append(ToolCall(_get(item, 'call_id'), _get(item, 'name'),
                                      _args(_get(item, 'arguments'))))
            elif kind == 'web_search_call':
                searches += 1
        reason = _get(_get(resp, 'incomplete_details'), 'reason')
        if refused or reason == 'content_filter':
            finish = 'refusal'
        elif _get(resp, 'status') == 'incomplete' and reason == 'max_output_tokens':
            finish = 'max_tokens'
        elif calls:
            finish = 'tool_calls'
        else:
            finish = 'end'
        served = _get(resp, 'model') or requested
        u = _get(resp, 'usage')
        cached = _get(_get(u, 'input_tokens_details'), 'cached_tokens') or 0
        usage = Usage(self.name, served, max(0, (_get(u, 'input_tokens') or 0) - cached),
                      _get(u, 'output_tokens') or 0, 0, cached, searches)
        return Turn(text='\n\n'.join(texts).strip(), tool_calls=calls, finish=finish, usage=usage,
                    attempts=[usage], model=served, replay=[_dump(i) for i in output])

    def probe(self, model):
        try:
            self.client.models.retrieve(model)
        except _OPENAI_ERRORS as e:
            raise _sdk_error(openai, e) from None


# ---------------------------------------------------------------- OpenAI-compatible (Chat Completions)

_FINISH = {'length': 'max_tokens', 'content_filter': 'refusal', 'tool_calls': 'tool_calls'}


class OpenAICompatibleProvider:
    """Any server that speaks OpenAI Chat Completions: Ollama, vLLM, LM Studio, llama.cpp,
    OpenRouter and others. Tool calls and JSON output depend on the model; there is no hosted
    search, prompt-cache control or effort."""
    caps = Caps(tools=True, json_schema=True)

    def __init__(self, api_key, base_url, name='openai-compatible', timeout=300, max_retries=2,
                 client=None):
        if client is None:
            if openai is None:
                raise RuntimeError('the openai package is not installed')
            client = openai.OpenAI(api_key=api_key or 'none', base_url=base_url,
                                   timeout=timeout, max_retries=max_retries)
        self.client, self.name, self.base_url = client, name, base_url

    @staticmethod
    def _messages(system, messages):
        out = [{'role': 'system', 'content': system}]
        for m in messages:
            role = m['role']
            if role == 'user':
                out.append({'role': 'user', 'content': m['text']})
            elif role == 'assistant':
                msg = {'role': 'assistant', 'content': m.get('text') or ''}
                if m.get('tool_calls'):
                    msg['tool_calls'] = [{'id': c.id, 'type': 'function', 'function': {
                        'name': c.name, 'arguments': c.args if isinstance(c.args, str)
                        else json.dumps(c.args)}} for c in m['tool_calls']]
                out.append(msg)
            elif role == 'tool_results':
                out += [{'role': 'tool', 'tool_call_id': r.id,
                         'content': ('Error: ' + r.content) if r.is_error else r.content}
                        for r in m['results']]
            else:
                raise ValueError(f'unknown message role {role!r}')
        return out

    def turn(self, *, model, system, messages, tools=(), max_tokens, effort=None,
             json_schema=None, search=None, fallback=False, cache=False):
        if search:
            raise ValueError(f'{self.name} has no hosted web search')
        kw = {'model': model, 'messages': self._messages(system, messages), 'max_tokens': max_tokens}
        if tools:
            kw['tools'] = [{'type': 'function', 'function': {
                'name': d.name, 'description': d.description, 'parameters': d.schema,
                **({'strict': True} if d.strict else {})}} for d in tools]
        if json_schema:
            kw['response_format'] = {'type': 'json_schema', 'json_schema': {
                'name': 'answer', 'schema': json_schema, 'strict': True}}
        try:
            resp = self.client.chat.completions.create(**kw)
        except _OPENAI_ERRORS as e:
            raise _sdk_error(openai, e) from None
        return self.normalize(resp, model)

    def normalize(self, resp, requested):
        choices = _get(resp, 'choices') or []
        if not choices:
            raise ProviderError('unavailable', f'{self.name}: response had no choices')
        choice = choices[0]
        msg = _get(choice, 'message')
        calls = [ToolCall(_get(c, 'id') or f'call_{i}', _get(_get(c, 'function'), 'name'),
                          _args(_get(_get(c, 'function'), 'arguments')))
                 for i, c in enumerate(_get(msg, 'tool_calls') or [])]
        finish = _FINISH.get(_get(choice, 'finish_reason'), 'end')
        if _get(msg, 'refusal'):
            finish = 'refusal'
        elif calls:            # some servers report 'stop' alongside tool calls
            finish = 'tool_calls'
        elif finish == 'tool_calls':
            finish = 'end'
        served = _get(resp, 'model') or requested
        u = _get(resp, 'usage')
        cached = _get(_get(u, 'prompt_tokens_details'), 'cached_tokens') or 0
        usage = Usage(self.name, served, max(0, (_get(u, 'prompt_tokens') or 0) - cached),
                      _get(u, 'completion_tokens') or 0, 0, cached)
        return Turn(text=(_get(msg, 'content') or '').strip(), tool_calls=calls, finish=finish,
                    usage=usage, attempts=[usage], model=served)

    def probe(self, model):
        try:
            self.client.models.retrieve(model)
        except _OPENAI_ERRORS as e:
            raise _sdk_error(openai, e) from None

    def check_tools(self, model):
        """Ask the model to call a tool, since local servers don't say which models can.
        Returns None when it did, else why not. Raises ProviderError when the server can't be
        asked (down, bad key): the caller decides whether that stops startup."""
        ping = ToolDef('ping', 'Answer the health check.', {
            'type': 'object', 'properties': {}, 'additionalProperties': False})
        try:
            t = self.turn(model=model, system='You are a health check. Call the ping tool.',
                          messages=[{'role': 'user', 'text': 'Call ping now.'}], tools=[ping],
                          max_tokens=256)
        except ProviderError as e:
            if e.kind == 'bad_request':
                return f'{model} refused a request with tools ({e})'
            raise
        if not any(c.name == 'ping' for c in t.tool_calls):
            return f'{model} answered without calling the test tool'
        return None


# ---------------------------------------------------------------- choosing a provider

NAMES = ('anthropic', 'bedrock', 'openai', 'openai-compatible', 'ollama')
OLLAMA_URL = 'http://ollama:11434/v1'


def is_local(base_url):
    """True for an endpoint on this machine or the home network: a loopback or private
    address, or a name with no dots (a Docker service) or a home-network suffix."""
    host = (urllib.parse.urlsplit(base_url or '').hostname or '').lower()
    if not host:
        return False
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private or ip.is_link_local
    except ValueError:
        return '.' not in host or host.endswith(('.local', '.lan', '.internal', '.home.arpa',
                                                 '.localhost'))


def make(name, secret, timeout=300, fallbacks='default'):
    """The provider called `name`. secret(NAME) -> a credential (env, NAME_FILE or Docker
    secret) or None. Raises ValueError with a message for the operator."""
    if name == 'anthropic':
        key = secret('ANTHROPIC_API_KEY') or secret('LLM_API_KEY')
        if not key:
            raise ValueError('ANTHROPIC_API_KEY is not set')
        return AnthropicProvider(key, fallbacks=fallbacks, timeout=timeout)
    if name == 'bedrock':
        region = os.environ.get('AWS_REGION') or os.environ.get('AWS_DEFAULT_REGION')
        if not region:
            raise ValueError('LLM_PROVIDER=bedrock needs AWS_REGION, e.g. us-east-1')
        return BedrockProvider(region, api_key=secret('AWS_BEARER_TOKEN_BEDROCK'),
                               access_key=secret('AWS_ACCESS_KEY_ID'),
                               secret_key=secret('AWS_SECRET_ACCESS_KEY'),
                               session_token=secret('AWS_SESSION_TOKEN'),
                               profile=os.environ.get('AWS_PROFILE') or None, timeout=timeout)
    if name == 'openai':
        key = secret('OPENAI_API_KEY') or secret('LLM_API_KEY')
        if not key:
            raise ValueError('OPENAI_API_KEY is not set')
        return OpenAIProvider(key, base_url=os.environ.get('OPENAI_BASE_URL') or None,
                              timeout=timeout)
    if name == 'openai-compatible':
        url = os.environ.get('LLM_BASE_URL', '').strip()
        if not url:
            raise ValueError('LLM_PROVIDER=openai-compatible needs LLM_BASE_URL, e.g. '
                             'http://vllm:8000/v1')
        return OpenAICompatibleProvider(secret('LLM_API_KEY'), url, timeout=timeout)
    if name == 'ollama':
        url = os.environ.get('LLM_BASE_URL', '').strip() or OLLAMA_URL
        return OpenAICompatibleProvider(secret('LLM_API_KEY') or 'ollama', url, name='ollama',
                                        timeout=timeout)
    raise ValueError(f"unknown provider {name!r}: use one of {', '.join(NAMES)}")


def free(provider):
    """Whether this provider's usage costs nothing (a model on the home network)."""
    return provider.name == 'ollama' or (
        isinstance(provider, OpenAICompatibleProvider) and is_local(provider.base_url))
