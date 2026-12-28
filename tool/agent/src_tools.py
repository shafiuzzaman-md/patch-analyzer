#!/usr/bin/env python3
"""src_tools.py -- the agent's view of the program: one directory tree, read-only.

Served to the claude CLI over MCP on stdio, as three tools: read, grep and glob, every
one confined to the tree given on the command line. The CLI's own file tools are not
offered to the agent, because its permission rules confine Read but not Grep or Glob;
here the confinement is this file's, and the boundary test drives it directly.

    python3 src_tools.py <root>
"""
import fnmatch, json, os, subprocess, sys

TOOLS = [
    {"name": "read", "description": "Read a file of the program's source tree, with line numbers; start and end select lines.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}, "start": {"type": "integer"}, "end": {"type": "integer"}},
                     "required": ["path"]}},
    {"name": "grep", "description": "Search the source tree (C sources and headers) for an extended regular expression; matching lines as path:line:text, at most 200.",
     "inputSchema": {"type": "object", "properties": {"pattern": {"type": "string"}, "path": {"type": "string", "description": "a subtree, default the whole tree"}},
                     "required": ["pattern"]}},
    {"name": "glob", "description": "List files of the source tree whose path matches a glob such as **/*.h or config*.h, at most 500.",
     "inputSchema": {"type": "object", "properties": {"pattern": {"type": "string"}}, "required": ["pattern"]}},
]
READ_CAP, GREP_CAP, GLOB_CAP = 200_000, 200, 500


class Tree:
    def __init__(self, root):
        self.root = os.path.realpath(root)

    def inside(self, path):
        """The real path of `path` under the tree, an absolute path taken as relative to
        it; anything that resolves outside, or does not exist, is refused."""
        full = os.path.realpath(os.path.join(self.root, (path or ".").lstrip("/")))
        if full != self.root and not full.startswith(self.root + os.sep):
            raise ValueError(f"{path}: outside the source tree")
        if not os.path.exists(full):
            raise ValueError(f"{path}: no such file in the source tree")
        return full

    def read(self, path, start=None, end=None):
        with open(self.inside(path), errors="replace") as fh:
            lines = fh.read().split("\n")
        s, e = max(1, start or 1), min(len(lines), end or len(lines))
        return "".join(f"{i}\t{lines[i - 1]}\n" for i in range(s, e + 1))[:READ_CAP]

    def grep(self, pattern, path=None):
        r = subprocess.run(["grep", "-rnE", "--include=*.c", "--include=*.h", "--include=*.inc", "--include=*.in",
                            "-m", "20", "--", pattern, self.inside(path)], capture_output=True, text=True)
        out = [l.replace(self.root + os.sep, "", 1) for l in r.stdout.split("\n") if l][:GREP_CAP]
        return "\n".join(out) or "(no matches)"

    def glob(self, pattern):
        out = []
        for d, _, fs in os.walk(self.root):
            for f in fs:
                rel = os.path.relpath(os.path.join(d, f), self.root)
                if fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(f, pattern):
                    out.append(rel)
        return "\n".join(sorted(out)[:GLOB_CAP]) or "(no files)"

    def call(self, name, args):
        if name not in ("read", "grep", "glob"):
            raise ValueError(f"no tool {name}")
        return getattr(self, name)(**args)


def serve(tree, inp=sys.stdin, out=sys.stdout):
    """The MCP conversation: initialize, tools/list, tools/call; one JSON object per line."""
    def reply(i, result=None, error=None):
        m = {"jsonrpc": "2.0", "id": i}
        m.update({"error": {"code": -32000, "message": error}} if error else {"result": result})
        out.write(json.dumps(m) + "\n"); out.flush()
    for line in inp:
        try:
            req = json.loads(line)
        except ValueError:
            continue
        method, i, params = req.get("method"), req.get("id"), req.get("params") or {}
        if method == "initialize":
            reply(i, {"protocolVersion": params.get("protocolVersion", "2024-11-05"), "capabilities": {"tools": {}},
                      "serverInfo": {"name": "src", "version": "1"}})
        elif method == "tools/list":
            reply(i, {"tools": TOOLS})
        elif method == "tools/call":
            try:
                reply(i, {"content": [{"type": "text", "text": tree.call(params.get("name"), params.get("arguments") or {})}]})
            except Exception as e:                     # the refusal is the agent's to read
                reply(i, {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True})
        elif i is not None:
            reply(i, error=f"unknown method {method}")


if __name__ == "__main__":
    serve(Tree(sys.argv[1]))
