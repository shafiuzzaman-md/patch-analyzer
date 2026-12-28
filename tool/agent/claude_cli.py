"""Run the Claude Code agent headless, through the `claude` CLI and its own login.

The agent proposes; the engine decides. Every call uses `--output-format json`, so the
result carries cost, tokens and duration; `record_usage` appends one JSONL row to
$VP_USAGE_LOG when it is set and returns the plain text either way.
"""
from __future__ import annotations
import json, os, subprocess

from . import claude_semaphore

# One row per agent call, appended by record_usage for both backends, so the cost of a task can be summed
# across processes and containers (synthesize.agent_proposer points this at one file per task; loop.spent reads it).
USAGE_LOG_ENV = "VP_USAGE_LOG"


def main_model(d):
    """Which model did the work. The CLI reports usage per model and a call also spends a
    little on a small model for its own bookkeeping, so the largest share answers, not
    whichever name the report happens to list first."""
    used = d.get("modelUsage") or {}
    if not used:
        return d.get("model") or None
    def share(item):
        v = item[1] if isinstance(item[1], dict) else {}
        return (v.get("outputTokens") or 0, v.get("costUSD") or 0)
    return max(used.items(), key=share)[0]


def record_usage(stdout, label="", extra=None):
    """(result_text, usage_record) from a `--output-format json` result. A result that
    does not parse is returned raw with a parse_error record, so a run never breaks on
    telemetry."""
    text, rec = stdout, {"label": label, "cost_usd": None, "input_tokens": None, "output_tokens": None,
                         "cache_read_tokens": None, "duration_ms": None, "num_turns": None}
    try:
        d = json.loads(stdout)
        text = d.get("result", stdout) or ""
        u = d.get("usage", {}) or {}
        rec.update(cost_usd=d.get("total_cost_usd"), input_tokens=u.get("input_tokens"),
                   output_tokens=u.get("output_tokens"), cache_read_tokens=u.get("cache_read_input_tokens"),
                   cache_creation_tokens=u.get("cache_creation_input_tokens"),
                   duration_ms=d.get("duration_ms"), num_turns=d.get("num_turns"),
                   session_id=d.get("session_id"), is_error=d.get("is_error"),
                   model=main_model(d))
    except Exception:
        rec["parse_error"] = True
    if extra:
        rec.update(extra)
    log = os.environ.get(USAGE_LOG_ENV)
    if log:
        try:
            with open(log, "a") as f:
                f.write(json.dumps(rec) + "\n")
        except Exception:
            pass
    return text, rec


def is_rate_limited(stdout, stderr=""):
    """Whether the result is a usage-cap or rate-limit refusal, which is waited out, rather
    than a dead login or a real error; read from the text and the JSON status."""
    low = ((stdout or "") + "\n" + (stderr or "")).lower()
    if any(m in low for m in ("session limit", "usage limit", "rate limit", "rate_limit",
                              "429", "overloaded", "quota", "too many requests", "resets at",
                              "resets ")):
        return True
    try:
        d = json.loads(stdout)
        st = (str(d.get("api_error_status") or "") + str(d.get("subtype") or "")).lower()
        return "429" in st or "rate" in st or "limit" in st
    except Exception:
        return False


def is_flagged(stdout, stderr=""):
    """Whether a safety classifier refused the prompt; retrying the same prompt changes nothing."""
    low = ((stdout or "") + "\n" + (stderr or "")).lower()
    return any(m in low for m in ("safeguards flagged", "cyber verification program",
                                  "flagged by our safety", "usage policy"))


def is_transient(stdout, stderr=""):
    """Whether the result is a transient server error (a 500), which is retried, rather than a dead login or a cap."""
    low = ((stdout or "") + "\n" + (stderr or "")).lower()
    if any(m in low for m in ("internal server error", "bad gateway", "service unavailable",
                              "gateway timeout", " 500 ", " 502 ", " 503 ", " 504 ", " 529 ",
                              "error: 500", "error: 502", "error: 503", "error: 529")):
        return True
    try:
        d = json.loads(stdout)
        st = str(d.get("api_error_status") or "")
        return st.strip() in ("500", "502", "503", "504", "529")
    except Exception:
        return False


# Under --permission-mode bypassPermissions, --allowedTools only pre-approves, so
# "no tools" is said with --tools "", which removes every built-in tool (ToolSearch,
# Monitor and Workflow among them, which no list here names); this list is a second line.
ALL_TOOLS = ("Read,Grep,Glob,Bash,Write,Edit,MultiEdit,NotebookEdit,WebFetch,"
             "WebSearch,Agent,Task,TodoWrite,LS,Skill")


# What VP_AGENT_BACKEND may name; VP_AGENT, a command with no tools, is the other way in.
BACKENDS = ("claude", "openai")


def agent_ready(model=None):
    """(ok, why): the agent can be called, the claude CLI installed and logged in or the
    endpoint and model named, checked before any round is spent, so a missing login or
    endpoint is reported as itself and not as a budget exhausted. `model` is the run's
    --model, which an endpoint takes where VP_MODEL names none."""
    import shutil
    command = os.environ.get("VP_AGENT")
    backend = os.environ.get("VP_AGENT_BACKEND") or "claude"
    if backend not in BACKENDS:
        return False, f"VP_AGENT_BACKEND={backend}: the backends are 'claude' (the default) and 'openai'"
    if backend == "openai":
        if command:
            return False, "VP_AGENT and VP_AGENT_BACKEND=openai both name the agent; unset one"
        from . import openai_agent
        return openai_agent.ready(model)
    if command:
        exe = command.split()[0]
        if not (shutil.which(exe) or os.path.exists(exe)):
            return False, f"VP_AGENT names {exe!r}, which is not on PATH"
        if "openai_compat.py" in command:          # the bundled command has no default endpoint or model either
            from . import openai_agent
            try:
                openai_agent.endpoint(model)
            except openai_agent.NotConfigured as e:
                return False, str(e)
        return True, f"command {command!r}"
    if not shutil.which("claude"):
        return False, "the claude CLI is not installed (npm install -g @anthropic-ai/claude-code)"
    try:
        r = subprocess.run(["claude", "auth", "status"], capture_output=True, text=True, timeout=60)
        status = json.loads(r.stdout or "{}")
    except (subprocess.TimeoutExpired, ValueError):
        return False, "claude auth status gave no answer"
    if not status.get("loggedIn"):
        return False, "the claude CLI is not logged in (run `claude auth login` once)"
    return True, f"logged in via {status.get('authMethod', '?')}"


SRC_TOOLS = "mcp__src__read,mcp__src__grep,mcp__src__glob"
# phase1_tools.py's instruments, offered only where a target is named, since each runs
# against that target's vulnerable module.
def vp_tools():
    """VP_TOOLS, and the contract synthesis loop's own KLEE run (phase1_tools klee) under VP_L_LOOP=1."""
    return VP_TOOLS + (",mcp__vp__klee" if os.environ.get("VP_L_LOOP") == "1" else "")


VP_TOOLS = ("mcp__vp__build,mcp__vp__slice,mcp__vp__validate,mcp__vp__explore,"
            "mcp__vp__inspect")


def claude_argv(prompt, add_dirs=(), tools="Read,Grep,Glob,Bash,Write", model=None,
                permission="bypassPermissions", mcp_config=None, instruments=False, resume=None):
    """The exact command run_claude executes, so a test can assert on it. The prompt is
    not in it: it is written to the CLI's stdin, so its length is not bounded by argv.
    With `mcp_config` the agent's only tools are src_tools.py's three, plus the instruments
    with `instruments`, and the CLI has none of its own; with no tools and no `mcp_config`
    it has no tool at all."""
    if mcp_config:
        allowed = SRC_TOOLS + ("," + vp_tools() if instruments else "")
        cmd = ["claude", "-p", "--mcp-config", mcp_config, "--strict-mcp-config", "--tools", "",
               "--allowedTools", allowed, "--disallowedTools", ALL_TOOLS,
               "--permission-mode", permission, "--output-format", "json"]
    else:
        cmd = ["claude", "-p", "--allowedTools", tools, "--permission-mode", permission,
               "--output-format", "json"]
        if not tools:
            cmd += ["--tools", "", "--strict-mcp-config", "--disallowedTools", ALL_TOOLS]
    for d in add_dirs:
        if d:
            cmd += ["--add-dir", d]
    if model:
        cmd += ["--model", model]
    if resume:
        # One agent working one question at a time: the previous call's session, continued, so the answer to
        # this question follows the last rather than starting cold. Only ever passed WITH an id, since a bare
        # --resume opens the CLI's interactive picker.
        cmd += ["--resume", resume]
    return cmd


def mcp_config_for(source_root, cwd, target=None, work=None, budget=1800, blind_dir=None):
    """The MCP configuration written in `cwd`.

    `src` is src_tools.py over `source_root`, read-only. Where a target and a work root
    are named, `vp` is phase1_tools.py beside it, which offers the engine's own build,
    slice, validate, explore and inspect against that target's vulnerable module. With
    `blind_dir` the instruments compile against that candidate-free view of the target
    directory, so nothing beside the vulnerable module is on their include path.
    """
    path = os.path.join(cwd, "mcp.json")
    here = os.path.dirname(os.path.abspath(__file__))
    servers = {"src": {"command": "python3",
                       "args": [os.path.join(here, "src_tools.py"), os.path.abspath(source_root)]}}
    if target and work:
        servers["vp"] = {"command": "python3",
                         "args": [os.path.join(here, "phase1_tools.py"), target,
                                  os.path.abspath(work), str(budget)]
                                 + ([os.path.abspath(blind_dir)] if blind_dir else [])}
    with open(path, "w") as fh:
        json.dump({"mcpServers": servers}, fh)
    return path


def run_claude(prompt, add_dirs=(), tools="Read,Grep,Glob,Bash,Write", cwd=None, model=None,
               timeout=1800, permission="bypassPermissions", label="claude_cli", usage=None,
               source_root=None, target=None, work=None, tool_budget=1800, blind_dir=None, resume=None):
    """The agent's final text. The call runs under `claude_slot`, so concurrent processes
    share one account quota, and its usage record is appended to `usage` when given.
    With `source_root` the agent reads that tree, and nothing else, through src_tools.py;
    with `target` and `work` as well it also gets phase1_tools.py's instruments, compiling
    against `blind_dir`, the candidate-free view of the target directory."""
    cfg = (mcp_config_for(source_root, cwd or ".", target, work, tool_budget, blind_dir)
           if source_root else None)
    cmd = claude_argv(prompt, add_dirs, tools, model, permission,
                      mcp_config=cfg, instruments=bool(target and work), resume=resume)
    try:
        with claude_semaphore.claude_slot():
            # The prompt goes on stdin, not argv, since a large prompt can exceed the argument limit.
            r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                               input=prompt)
    except subprocess.TimeoutExpired as e:
        # the marker synthesize.py's guard reads; one spelling, or a timeout is
        # charged to the agent as a harness it never wrote. The call spent, so it is recorded: its cost is read
        # from whatever result the CLI printed before it was stopped, else flagged unknown.
        part = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        _, rec = record_usage(part, label=label, extra={"timed_out": True, "duration_ms": int(timeout * 1000)})
        if rec.get("cost_usd") is None:
            rec["cost_unknown"] = True
        if usage is not None:
            usage.append(rec)
        return "[agent timed out]"
    out, rec = record_usage(r.stdout or "", label=label)
    if usage is not None:
        usage.append(rec)
    if rec.get("is_error"):
        # an API error, not a reply; a usage cap is reported apart because it passes
        text = (out or "the CLI reported an API error").strip()
        if is_flagged(out, r.stderr or ""):
            return "[agent refused] " + text
        if is_rate_limited(out, r.stderr or ""):
            return "[agent rate limited] " + text
        if is_transient(out, r.stderr or ""):
            return "[agent server error] " + text
        return "[agent error] " + text
    if r.returncode != 0 and r.stderr:
        out += "\n[stderr]\n" + r.stderr[-1500:]
    return out
