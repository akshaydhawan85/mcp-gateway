#!/usr/bin/env python3
"""Talk to a running gateway like an MCP client would: python3 examples/client_demo.py http://127.0.0.1:8080/mcp API_KEY"""
import json
import sys
import urllib.error
import urllib.request

url, key = sys.argv[1], sys.argv[2]
_id = 0


def rpc(method, **params):
    global _id
    _id += 1
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": _id, "method": method, "params": params}).encode(),
                                 {"Content-Type": "application/json", "Authorization": f"Bearer {key}"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        return {"http_error": e.code}


print("initialize ->", rpc("initialize", protocolVersion="2025-06-18", capabilities={}, clientInfo={"name": "demo", "version": "1"})["result"]["serverInfo"])
print("tools/list ->", [t["name"] for t in rpc("tools/list")["result"]["tools"]])
print("add(2, 3) ->", rpc("tools/call", name="demo__add", arguments={"a": 2, "b": 3})["result"]["content"][0]["text"])
print("bad arguments ->", rpc("tools/call", name="demo__add", arguments={"a": "two"}).get("error", {}).get("message"))
print("denied tool ->", rpc("tools/call", name="demo__delete_everything", arguments={}).get("error", {}).get("message"))
