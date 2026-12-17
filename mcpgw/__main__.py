"""python -m mcpgw serve config.json | python -m mcpgw new-key"""
import json
import os
import sys

from .config import load, new_key
from .server import make_server


def main(argv):
    if len(argv) >= 2 and argv[1] == "new-key":
        key, digest = new_key()
        print(f"API key (give this to the client, it is shown once):\n  {key}\nPut this in config.json as \"key_sha256\":\n  {digest}")
        return 0
    if len(argv) >= 3 and argv[1] == "serve":
        host, port = os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8080"))
        origins = [o for o in os.environ.get("MCPGW_ALLOWED_ORIGINS", "").split(",") if o]
        if host not in ("127.0.0.1", "localhost", "::1"):
            print("warning: listening beyond loopback without TLS; put the gateway behind a TLS-terminating proxy.", file=sys.stderr)
        gw = load(argv[2])
        server = make_server(gw, host, port, origins)
        print(f"mcpgw listening on http://{host}:{port}/mcp with {len(gw.upstreams)} upstream(s)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            for u in gw.upstreams.values():
                u.close()
        return 0
    print("usage: python -m mcpgw serve CONFIG.json | python -m mcpgw new-key", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
