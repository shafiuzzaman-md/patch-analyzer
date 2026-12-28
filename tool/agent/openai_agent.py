"""Run the agent through any OpenAI-compatible chat-completions endpoint with tool calling.

The same rounds as claude_cli.py, so the model is the one thing that changes. The prompt goes
in as the one user message, the final reply comes back as the CLI's result does, and the tools
are the claude path's own: src_tools.py and phase1_tools.py, started from the configuration
mcp_config_for writes, with the same roots, budget and instruments' view, and spoken to over
stdio as the CLI speaks to them. The model is offered the tools the CLI would allow (SRC_TOOLS,
and VP_TOOLS where a target is named) under the names the prompt uses, and nothing else. It has
no shell and no file access beyond them, and a call to any other name is refused, the refusal
being that call's result. The instruments run the model's harness confined (common/confine.py),
so it reaches no candidate, no other process and no key, and the key is not in the tool
servers' environment either. A hosted API and a local server are alike to it.

    VP_AGENT_BACKEND=openai   selects it (synthesize.py's OpenAIProposer)
    VP_AGENT_URL              the endpoint, as its full URL (.../v1/chat/completions); no default
    VP_MODEL                  the model, or the run's --model; no default
    VP_AGENT_KEY              the API key, sent as a bearer token; none for a local server
    VP_AGENT_MAX_TOOL_CALLS   tool calls one round may make (default 100)
    VP_AGENT_CALL_TIMEOUT     seconds one request to the endpoint may take (default 900); a
                              tool call has what is left of the round, as under the CLI
    VP_AGENT_PRICE            "<input>,<output>[,<cached input>]" in US dollars per million
                              tokens, cached input at the input price where no third is
                              given; a round's usage record carries a cost only where it is set
"""
from __future__ import annotations
import json, os, re, select, signal, subprocess, threading, time
import urllib.error, urllib.parse, urllib.request

from . import claude_cli, claude_semaphore

URL_ENV, MODEL_ENV, KEY_ENV = "VP_AGENT_URL", "VP_MODEL", "VP_AGENT_KEY"
CALLS_ENV, TIMEOUT_ENV, PRICE_ENV = "VP_AGENT_MAX_TOOL_CALLS", "VP_AGENT_CALL_TIMEOUT", "VP_AGENT_PRICE"
MAX_CALLS, CALL_TIMEOUT = 100, 900
# A 429, a 5xx or a dropped connection is asked again this often inside a round, after
# RETRY_WAIT seconds times the try, before the round ends on it and the proposer waits it out.
RETRIES, RETRY_WAIT = 2, 10
RETRY_STATUS = (429, 500, 502, 503, 504, 529)
TRANSCRIPT = "openai_transcript.jsonl"   # beside the agent's files, one line per call


def hide_environ():
    """Keep this process's environment out of another process's reach. VP_AGENT_KEY reaches
    the endpoint from here but the tool servers never carry it (Servers.start drops it); this
    process still holds it, and the agent's harness runs under the vp server below this one, so
    PR_SET_DUMPABLE=0 makes /proc/<this pid>/environ unreadable to it. Best effort, idempotent."""
    try:
        import ctypes
        ctypes.CDLL(None, use_errno=True).prctl(ctypes.c_int(4), ctypes.c_ulong(0),
                                                ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0))
    except (OSError, AttributeError, ValueError):
        pass


class NotConfigured(Exception):
    """The endpoint or the model is not named, or a bound or price does not parse."""


class ServerError(Exception):
    """A tool server did not start, or is gone."""


def endpoint(model=None):
    """(url, model) from the environment, `model` being the run's --model. Neither has a
    default, so a missing one raises NotConfigured, naming it."""
    url = (os.environ.get(URL_ENV) or "").strip()
    model = (model or os.environ.get(MODEL_ENV) or "").strip()
    missing = [n for n, v in ((URL_ENV, url), (MODEL_ENV, model)) if not v]
    if missing:
        raise NotConfigured(f"{' and '.join(missing)} not set: an OpenAI-compatible agent names its "
                            f"chat-completions endpoint and its model, and neither has a default")
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("http", "https") or not u.netloc:
        raise NotConfigured(f"{URL_ENV} is not an http:// or https:// URL")
    return url, model


def config(model=None):
    """The endpoint, model, key, bounds and price, from the environment alone."""
    url, model = endpoint(model)
    try:
        calls = int(os.environ.get(CALLS_ENV) or MAX_CALLS)
        wait = float(os.environ.get(TIMEOUT_ENV) or CALL_TIMEOUT)
        price = [float(p) for p in os.environ[PRICE_ENV].split(",")] if os.environ.get(PRICE_ENV) else None
    except ValueError as e:
        raise NotConfigured(f"{CALLS_ENV}, {TIMEOUT_ENV} or {PRICE_ENV} is not a number ({e})")
    if price is not None and len(price) not in (2, 3):
        raise NotConfigured(f"{PRICE_ENV} is '<input>,<output>[,<cached input>]', in US dollars "
                            f"per million tokens")
    return {"url": url, "model": model, "key": os.environ.get(KEY_ENV) or "",
            "max_calls": max(0, calls), "call_timeout": max(1.0, wait), "price": price}


def ready(model=None):
    """(ok, why) for claude_cli.agent_ready. Nothing is sent, since endpoints differ in what
    they answer besides chat completions; one that does not answer ends the first call."""
    try:
        c = config(model)
    except NotConfigured as e:
        return False, str(e)
    u = urllib.parse.urlsplit(c["url"])
    return True, f"{c['model']} through {u.scheme}://{u.netloc}"


class Servers:
    """The MCP servers of one configuration, each a child process leading its own session,
    spoken to over stdio one JSON object per line, as the claude CLI speaks to them. Only the
    tools `allowed` names are offered, as mcp__<server>__<tool>, the names the CLI gives them."""

    def __init__(self, cwd, allowed):
        self.cwd, self.allowed = cwd or ".", set(allowed)
        self.procs, self.buf, self.stopped, self.owner, self.offered = {}, {}, {}, {}, []
        self.seq = 0

    def start(self, config_path, deadline):
        with open(config_path) as fh:
            servers = json.load(fh).get("mcpServers") or {}
        env = {k: v for k, v in os.environ.items() if k != KEY_ENV}     # the key stays with the loop
        for name, spec in servers.items():
            log = os.path.join(self.cwd, f"mcp_{name}.log")
            with open(log, "ab") as err:
                self.procs[name] = subprocess.Popen([spec["command"], *spec.get("args", [])],
                                                    cwd=self.cwd, env=env, stdin=subprocess.PIPE,
                                                    stdout=subprocess.PIPE, stderr=err,
                                                    start_new_session=True)
            self.buf[name] = b""
            try:
                m = self.request(name, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                                      "clientInfo": {"name": "vp", "version": "1"}}, deadline)
                if m.get("error") is None:
                    self.send(name, {"jsonrpc": "2.0", "method": "notifications/initialized"})
                    m = self.request(name, "tools/list", {}, deadline)
            except (TimeoutError, ServerError) as e:
                m = {"error": str(e) or "no answer"}
            if m.get("error") is not None:
                raise ServerError(f"the {name} tool server did not start ({m['error']}); see {log}")
            for t in (m.get("result") or {}).get("tools") or []:
                full = f"mcp__{name}__{t.get('name')}"
                if full in self.allowed:
                    self.owner[full] = (name, t["name"])
                    self.offered.append({"type": "function", "function": {
                        "name": full, "description": t.get("description") or "",
                        "parameters": t.get("inputSchema") or {"type": "object", "properties": {}}}})

    def send(self, name, msg):
        try:
            self.procs[name].stdin.write((json.dumps(msg) + "\n").encode())
            self.procs[name].stdin.flush()
        except (OSError, ValueError) as e:              # its end of the pipe is closed
            raise ServerError(f"the {name} server is gone ({e})")

    def request(self, name, method, params, deadline):
        """The server's answer to one request, any other line it writes skipped."""
        self.seq += 1
        self.send(name, {"jsonrpc": "2.0", "id": self.seq, "method": method, "params": params})
        while True:
            try:
                m = json.loads(self.line(name, deadline))
            except ValueError:
                m = None
            if isinstance(m, dict) and m.get("id") == self.seq:
                return m
            if time.time() >= deadline:                 # a server that only writes other lines
                raise TimeoutError()

    def line(self, name, deadline):
        """The server's next line, read as it arrives and given up at `deadline`."""
        p = self.procs[name]
        while b"\n" not in self.buf[name]:
            left = deadline - time.time()
            if left <= 0:
                raise TimeoutError()
            if select.select([p.stdout], [], [], left)[0]:
                chunk = os.read(p.stdout.fileno(), 1 << 16)
                if not chunk:
                    raise ServerError(f"the {name} server exited")
                self.buf[name] += chunk
        line, self.buf[name] = self.buf[name].split(b"\n", 1)
        return line.decode("utf-8", "replace")

    def call(self, full, args, timeout):
        """What one tool call returns to the model, an error included. A server that gives no
        answer within `timeout` is stopped, and its tools refuse for the rest of the round."""
        name, tool = self.owner[full]
        if name in self.stopped:
            return f"error: the {name} tools are stopped for this round: {self.stopped[name]}"
        try:
            m = self.request(name, "tools/call", {"name": tool, "arguments": args}, time.time() + timeout)
        except TimeoutError:
            self.stop(name, f"{full} gave no answer within {timeout:.0f}s")
            return f"error: {self.stopped[name]}, so the {name} tools are stopped for this round"
        except ServerError as e:
            self.stop(name, str(e))
            return f"error: {e}"
        if m.get("error") is not None:
            e = m["error"]
            return f"error: {e.get('message') if isinstance(e, dict) else e}"
        res = m.get("result") or {}
        text = "\n".join(c.get("text") or "" for c in res.get("content") or []
                         if isinstance(c, dict) and c.get("type") == "text")
        return text or ("error: the tool failed" if res.get("isError") else "(no output)")

    def stop(self, name, why="the round is over"):
        """End one server and whatever it started, its session being its own."""
        self.stopped.setdefault(name, why)
        p = self.procs.pop(name, None)
        if p is None:
            return
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        for f in (p.stdin, p.stdout):
            try:
                f.close()
            except OSError:
                pass
        p.wait()

    def close(self):
        for name in list(self.procs):
            self.stop(name)


def run_agent(prompt, cwd=None, model=None, timeout=1800, label="openai_agent", usage=None,
              source_root=None, target=None, work=None, tool_budget=1800, blind_dir=None, resume=None):
    """The agent's final text, with run_claude's markers where a call gives no reply, and its
    usage record appended to `usage`, as run_claude does. With `source_root` the model reads
    that tree, and nothing else, through src_tools.py; with `target` and `work` as well it
    also runs phase1_tools.py's instruments, against `blind_dir` where one is given. An
    endpoint or model not named raises NotConfigured before anything is started. `resume` is accepted so this
    call has run_claude's shape and ignored: this backend carries no session of its own."""
    c = config(model)
    allowed = claude_cli.SRC_TOOLS.split(",") + (claude_cli.vp_tools().split(",") if target and work else [])
    cfg = (claude_cli.mcp_config_for(source_root, cwd or ".", target, work, tool_budget, blind_dir)
           if source_root else None)
    if cfg:
        hide_environ()      # the agent's harness runs below this process; keep the key out of its reach
    servers = Servers(cwd, allowed)
    tally = {"turns": 0, "calls": 0, "in": None, "out": None, "cached": None, "model": None,
             "messages": []}
    with claude_semaphore.claude_slot():
        t0 = time.time()
        deadline = t0 + timeout
        try:
            if cfg:
                servers.start(cfg, min(deadline, t0 + c["call_timeout"]))
            text = converse(prompt, c, servers, deadline, tally)
        except ServerError as e:
            text = f"[agent error] {e}"
        except Exception as e:                          # the loop's own failure ends this call, not the run
            text = f"[agent error] {type(e).__name__}: {e}"
        finally:
            servers.close()
    rec = record(text, c, tally, time.time() - t0, label)
    if usage is not None:
        usage.append(rec)
    try:
        with open(os.path.join(cwd or ".", TRANSCRIPT), "a") as fh:
            fh.write(json.dumps({"label": label, "model": rec.get("model"), "tools": sorted(servers.owner),
                                 "messages": tally["messages"], "result": text}) + "\n")
    except (OSError, TypeError, ValueError):
        pass
    return text


def converse(prompt, c, servers, deadline, tally):
    """The model's turns, each answered by running the tool calls it made, until it replies
    without one; that reply, or the marker the call ends on."""
    msgs = tally["messages"]
    msgs.append({"role": "user", "content": prompt})
    while True:
        spent = tally["calls"] >= c["max_calls"]
        body = {"model": c["model"], "messages": msgs}
        if servers.offered:
            body["tools"] = servers.offered
            if spent:
                body["tool_choice"] = "none"           # the calls are spent, so the reply is due
        failed, msg = ask(c, body, deadline, tally)
        if failed:
            return failed
        calls = msg.get("tool_calls") or []
        calls = calls if isinstance(calls, list) else [calls]
        if not calls or spent:
            msgs.append({"role": "assistant", "content": msg.get("content")})
            return text_of(msg.get("content"))
        turn = {"role": "assistant", "content": msg.get("content"), "tool_calls": []}
        if msg.get("reasoning_content") is not None:
            turn["reasoning_content"] = msg["reasoning_content"]   # some endpoints want it back beside its calls
        msgs.append(turn)
        for k, tc in enumerate(calls):
            if time.time() >= deadline:
                return "[agent timed out]"
            cid, name, args, why = parse_call(tc, f"call_{tally['turns']}_{k}")
            tally["calls"] += 1
            if tally["calls"] > c["max_calls"]:
                out = (f"error: this round's {c['max_calls']} tool calls are spent; reply now with "
                       f"the files the prompt asks for")
            else:
                out = dispatch(servers, name, args, why, deadline - time.time())
            # echoed as a valid call whatever was sent, since some endpoints parse their history
            turn["tool_calls"].append({"id": cid, "type": "function", "function": {
                "name": re.sub(r"[^A-Za-z0-9_-]", "_", name)[:64] or "unnamed",
                "arguments": json.dumps(args if args is not None else {})}})
            msgs.append({"role": "tool", "tool_call_id": cid, "content": out})


def parse_call(tc, fallback_id):
    """(id, name, arguments, why) of one tool call as the endpoint wrote it: a missing id is
    made up, a name loses a `functions.` prefix, and arguments that are not a JSON object
    come back as None with the reason."""
    tc = tc if isinstance(tc, dict) else {}
    fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
    cid = tc.get("id") if isinstance(tc.get("id"), str) and tc.get("id") else fallback_id
    name = fn.get("name").strip() if isinstance(fn.get("name"), str) else ""
    if name.startswith("functions."):
        name = name[len("functions."):]
    args, why = arguments(fn.get("arguments"))
    return cid, name, args, why


def arguments(raw):
    """(the arguments as an object, None), or (None, why they are not a JSON object)."""
    if isinstance(raw, dict):
        return raw, None
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return {}, None
    if isinstance(raw, str):
        try:
            v = json.loads(raw)
        except ValueError as e:
            return None, f"the arguments are not JSON ({e}): {raw[:200]}"
        if isinstance(v, dict):
            return v, None
    return None, f"the arguments are not a JSON object: {str(raw)[:200]}"


def dispatch(servers, name, args, why, timeout):
    """One call's result. A name the tools do not offer is refused whatever it asks, so
    nothing outside the allowlist runs; only then are the arguments looked at."""
    if name not in servers.owner:
        return (f"error: no such tool: {name or '(unnamed)'}. The tools are "
                f"{', '.join(sorted(servers.owner)) or 'none'}.")
    if why:
        return f"error: {why}"
    return servers.call(name, args, timeout)


def ask(c, body, deadline, tally):
    """(None, the model's next message), or (the marker the call ends on, None)."""
    data = json.dumps(body).encode()
    head = {"Content-Type": "application/json"}
    if c["key"]:
        head["Authorization"] = f"Bearer {c['key']}"
    for attempt in range(RETRIES + 1):
        left = deadline - time.time()
        if left <= 0:
            return "[agent timed out]", None
        status, raw, why = post(c["url"], data, head, min(c["call_timeout"], left))
        if why == "timeout":
            return "[agent timed out]", None
        wait = RETRY_WAIT * (attempt + 1)
        if (why or status in RETRY_STATUS) and attempt < RETRIES and deadline - time.time() > wait:
            time.sleep(wait)
            continue
        if why:
            return f"[agent error] the endpoint cannot be reached: {why}", None
        break
    try:
        doc = json.loads(raw)
    except ValueError:
        doc = None
    if status == 200 and not (isinstance(doc, dict) and doc.get("error") is not None):
        first = doc.get("choices") if isinstance(doc, dict) else None
        first = first[0] if isinstance(first, list) and first and isinstance(first[0], dict) else {}
        msg = first.get("message")
        if isinstance(msg, dict):
            count(doc, tally)
            if first.get("finish_reason") == "content_filter":
                return "[agent refused] the endpoint's content filter stopped the reply", None
            return None, msg
        return f"[agent error] the endpoint's answer holds no message: {snippet(raw)}", None
    return failure(status, doc, raw), None


def post(url, data, head, timeout):
    """(status, body, None), or (None, None, why) where nothing came back: one request, given
    up at `timeout` seconds even where the server holds the connection open without answering."""
    got = {}

    def go():
        try:
            req = urllib.request.Request(url, data=data, headers=head, method="POST")
            with urllib.request.urlopen(req, timeout=timeout) as r:
                got["answer"] = (r.status, r.read())
        except urllib.error.HTTPError as e:
            try:
                got["answer"] = (e.code, e.read())
            except Exception:
                got["answer"] = (e.code, b"")
        except Exception as e:                          # refused, reset, unresolved, timed out
            got["why"] = getattr(e, "reason", e)
    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(timeout)
    if "answer" in got:
        return got["answer"][0], got["answer"][1], None
    why = got.get("why")
    if why is None or isinstance(why, TimeoutError):
        return None, None, "timeout"
    return None, None, str(why) or type(why).__name__


def failure(status, doc, raw):
    """The marker for an answer that is not a reply, as run_claude reads the CLI's: a refusal,
    a cap, a server error or any other error, by the status where there is one."""
    err = doc.get("error") if isinstance(doc, dict) else None
    said = (err.get("message") if isinstance(err, dict) else err) or snippet(raw)
    text = f"HTTP {status}: " + " ".join(str(said).split())[:600]
    if claude_cli.is_flagged(text):
        return "[agent refused] " + text
    if status == 429 or (status == 200 and claude_cli.is_rate_limited(text)):
        return "[agent rate limited] " + text
    if status in RETRY_STATUS or (status == 200 and claude_cli.is_transient(text)):
        return "[agent server error] " + text
    return "[agent error] " + text


def snippet(raw):
    return " ".join((raw or b"").decode("utf-8", "replace").split())[:300]


def text_of(content):
    """A message's text, its content being a string or a list of parts."""
    if isinstance(content, list):
        return "".join(p.get("text") or "" for p in content if isinstance(p, dict))
    return content if isinstance(content, str) else ""


def count(doc, tally):
    """One answered turn into the call's tally: its tokens where the endpoint reports them,
    and the model it names. prompt_tokens counts the cached prompt tokens too, which an
    endpoint names as OpenAI (prompt_tokens_details), DeepSeek (prompt_cache_hit_tokens) or
    Kimi (cached_tokens) does; they are tallied apart, as the CLI's record keeps them."""
    tally["turns"] += 1
    tally["model"] = doc.get("model") or tally["model"]
    u = doc.get("usage") if isinstance(doc.get("usage"), dict) else {}
    details = u.get("prompt_tokens_details") if isinstance(u.get("prompt_tokens_details"), dict) else {}
    cached = next((v for v in (details.get("cached_tokens"), u.get("prompt_cache_hit_tokens"),
                               u.get("cached_tokens")) if number(v)), None)
    for k, v in (("in", u.get("prompt_tokens")), ("out", u.get("completion_tokens")), ("cached", cached)):
        if number(v):
            tally[k] = (tally[k] or 0) + int(v)


def number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def record(text, c, tally, seconds, label):
    """The call's usage record, made by claude_cli.record_usage from a report shaped as the
    CLI's, so both backends write the same record: input_tokens the prompt tokens read
    afresh, cache_read_tokens those read from the endpoint's cache, as the CLI counts them.
    A cost only where a price is set, cached input at its own price where one is given."""
    cached = tally["cached"] or 0
    fresh = None if tally["in"] is None else max(0, tally["in"] - cached)
    cost = None
    if c["price"] and (tally["in"] is not None or tally["out"] is not None):
        p = c["price"]
        cost = ((fresh or 0) * p[0] + cached * (p[2] if len(p) > 2 else p[0])
                + (tally["out"] or 0) * p[1]) / 1e6
    report = {"result": text, "total_cost_usd": cost, "duration_ms": int(seconds * 1000),
              "num_turns": tally["turns"], "model": tally["model"] or c["model"],
              "is_error": text.startswith(("[agent error]", "[agent refused]", "[agent rate limited]",
                                           "[agent server error]")),
              "usage": {"input_tokens": fresh, "output_tokens": tally["out"],
                        "cache_read_input_tokens": tally["cached"]}}
    extra = {"tool_calls": tally["calls"]}
    if text == "[agent timed out]":
        extra["timed_out"] = True
    return claude_cli.record_usage(json.dumps(report), label=label, extra=extra)[1]
