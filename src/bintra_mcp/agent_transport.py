"""Opt-in per-request MCP transport. No negotiation state is shared by clients."""
from copy import deepcopy

from bintra_reporting import contract

KEY = "bintra/agent-v1"


def requested(params):
    meta = params.get("_meta")
    return isinstance(meta, dict) and meta.get(KEY) is True


def shared_schema(names):
    """Factor only fields that vary in the v1 envelope. Limit names to this page."""
    names = list(names)
    if not names:
        return None
    schema = contract.output_schema(None)
    props = schema["properties"]
    props["tool"] = {"enum": names}
    extra = {
        name: contract.output_schema(name)["properties"]["data"]
        for name in names if name in contract.DATA_FIELDS
    }
    return {"schema": schema, "dataByTool": extra}


def expand_catalog(page):
    """Recover the standard tool definitions without another request or local registry."""
    result = deepcopy(page)
    shared = result.get("_meta", {}).pop(KEY, None)
    if not shared:
        return result
    names = set(shared["schema"]["properties"]["tool"]["enum"])
    for item in result["tools"]:
        name = item["name"]
        if name in names:
            schema = deepcopy(shared["schema"])
            props = schema["properties"]
            props["tool"] = {"const": name}
            if name in shared["dataByTool"]:
                props["data"] = shared["dataByTool"][name]
            item["outputSchema"] = schema
    return result
