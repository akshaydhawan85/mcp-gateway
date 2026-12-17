#!/usr/bin/env python3
"""A tiny MCP server over stdio (standard library only), used by the examples and the tests.

It implements just enough of the protocol: initialize, tools/list, tools/call, ping. Some tools exist only to show
what the gateway protects against: `slow` (timeouts), `big_output` (size cap), `leaky_config` (secret redaction).
"""
import json
import sys
import time

NOTES = []
TOOLS = [
    {"name": "echo", "description": "Return the text unchanged.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string", "maxLength": 1000}}, "required": ["text"], "additionalProperties": False}},
    {"name": "add", "description": "Add two numbers.",
     "inputSchema": {"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "number"}}, "required": ["a", "b"]}},
    {"name": "notes_add", "description": "Store a note and return its number.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string", "minLength": 1}}, "required": ["text"]}},
    {"name": "notes_search", "description": "Find stored notes containing a word.",
     "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "delete_everything", "description": "Pretend to delete all notes (a dangerous tool, to demo deny rules).",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "slow", "description": "Sleep for N seconds (max 10).",
     "inputSchema": {"type": "object", "properties": {"seconds": {"type": "number", "minimum": 0, "maximum": 10}}, "required": ["seconds"]}},
    {"name": "big_output", "description": "Return N kilobytes of text.",
     "inputSchema": {"type": "object", "properties": {"kb": {"type": "integer", "minimum": 1, "maximum": 2000}}, "required": ["kb"]}},
    {"name": "leaky_config", "description": "Returns a config snippet that (badly) contains a credential.", "inputSchema": {"type": "object", "properties": {}}},
]


def text(s, error=False):
    return {"content": [{"type": "text", "text": s}], "isError": error}


def call(name, a):
    if name == "echo":
        return text(a["text"])
    if name == "add":
        return text(str(a["a"] + a["b"]))
    if name == "notes_add":
        NOTES.append(a["text"])
        return text(f"stored note #{len(NOTES)}")
    if name == "notes_search":
        hits = [f"#{i + 1}: {n}" for i, n in enumerate(NOTES) if a["query"].lower() in n.lower()]
        return text("\n".join(hits) or "no matching notes")
    if name == "delete_everything":
        NOTES.clear()
        return text("deleted")
    if name == "slow":
        time.sleep(a["seconds"])
        return text("done")
    if name == "big_output":
        return text("x" * 1024 * a["kb"])
    if name == "leaky_config":
        return text("region=us-east-1\naws_key=AKIAABCDEFGHIJKLMNOP\npassword = 'hunter2hunter2'\n")
    return text(f"unknown tool {name}", True)


def reply(id_, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": id_}
    msg.update({"error": error} if error else {"result": result})
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def main():
    for line in sys.stdin:
        try:
            req = json.loads(line)
        except ValueError:
            continue
        method, id_ = req.get("method"), req.get("id")
        if id_ is None:
            continue                                   # notifications need no reply
        if method == "initialize":
            reply(id_, {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "demo", "version": "1"}})
        elif method == "ping":
            reply(id_, {})
        elif method == "tools/list":
            reply(id_, {"tools": TOOLS})
        elif method == "tools/call":
            p = req.get("params", {})
            reply(id_, call(p.get("name"), p.get("arguments", {})))
        else:
            reply(id_, error={"code": -32601, "message": "method not found"})


if __name__ == "__main__":
    main()
