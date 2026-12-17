"""JSON-RPC 2.0 helpers as used by the Model Context Protocol."""
PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL = -32700, -32600, -32601, -32602, -32603
RATE_LIMITED, UPSTREAM_ERROR = -32029, -32030          # implementation-defined server errors


class RpcError(Exception):
    def __init__(self, code: int, message: str, data=None):
        super().__init__(message)
        self.code, self.message, self.data = code, message, data


def error_response(id_, code, message, data=None):
    err = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": id_, "error": err}


def result_response(id_, result):
    return {"jsonrpc": "2.0", "id": id_, "result": result}


def validate_request(obj):
    """Return (id, method, params, is_notification) or raise RpcError(INVALID_REQUEST)."""
    if not isinstance(obj, dict) or obj.get("jsonrpc") != "2.0" or not isinstance(obj.get("method"), str):
        raise RpcError(INVALID_REQUEST, "expected a JSON-RPC 2.0 request object")
    params = obj.get("params", {})
    if not isinstance(params, dict):
        raise RpcError(INVALID_PARAMS, "params must be an object")
    is_note = "id" not in obj
    id_ = obj.get("id")
    if not is_note and (isinstance(id_, bool) or not isinstance(id_, (str, int))):
        raise RpcError(INVALID_REQUEST, "id must be a string or integer")
    return id_, obj["method"], params, is_note
