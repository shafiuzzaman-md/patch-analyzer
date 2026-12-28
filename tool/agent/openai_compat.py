#!/usr/bin/env python3
"""An agent behind an OpenAI-compatible chat API (a hosted API or a local server), with no
tools: the prompt on stdin, the model's reply on stdout. Named in VP_AGENT.

    VP_AGENT_URL   the chat completions endpoint, as its full URL; no default
    VP_AGENT_KEY   the API key; none for a local server
    VP_MODEL       the model; no default

openai_agent.py drives the same endpoints with the tool's own tools (VP_AGENT_BACKEND=openai).
"""
import json
import os
import sys
import urllib.error
import urllib.request

url = os.environ.get("VP_AGENT_URL", "")
key = os.environ.get("VP_AGENT_KEY", "")
model = os.environ.get("VP_MODEL", "")
timeout = int(os.environ.get("VP_AGENT_TIMEOUT", "900"))

missing = [n for n, v in (("VP_AGENT_URL", url), ("VP_MODEL", model)) if not v]
if missing:
    sys.exit(f"[agent error] {' and '.join(missing)} not set: name the chat-completions endpoint "
             f"and the model, neither of which has a default")

prompt = sys.stdin.read()
if not prompt.strip():
    sys.exit("[agent error] empty prompt received on stdin")

headers = {"Content-Type": "application/json"}
if key:
    headers["Authorization"] = f"Bearer {key}"

payload = json.dumps({
    "model": model,
    "messages": [{"role": "user", "content": prompt}],
    "temperature": 0
}).encode("utf-8")

req = urllib.request.Request(url, method="POST", data=payload, headers=headers)

# The tool reads the reply, so an error has to be visible in it, with what the server said.
try:
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.load(resp)
    content = body["choices"][0]["message"]["content"]
    if content is None:
        sys.exit("[agent error] model returned null content")
    print(content)
except urllib.error.HTTPError as e:
    err_body = e.read().decode("utf-8", errors="replace").strip()
    sys.exit(f"[agent error] {e}: {err_body}")
except (KeyError, IndexError):
    sys.exit(f"[agent error] unexpected API response payload: {json.dumps(body)}")
except Exception as e:
    sys.exit(f"[agent error] {e}")
