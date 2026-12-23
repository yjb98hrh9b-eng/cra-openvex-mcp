"""Offline CRA vulnerability reporting utilities."""
import argparse
import inspect
import json
import re
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

JUST = ("component_not_present", "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path", "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist")
STATUS = ("not_affected", "affected", "fixed", "under_investigation")


def project_dependencies(raw):
    try:
        import tomllib
    except ImportError:  # Python 3.10, simple PEP 621 arrays
        import ast
        section = re.search(r"(?ms)^\s*\[project\]\s*$(.*?)(?=^\s*\[|\Z)", raw)
        match = section and re.search(r"(?ms)^\s*dependencies\s*=\s*(\[.*?\])\s*(?:#.*)?$", section[1])
        if section and not re.search(r"(?m)^\s*dependencies\s*=", section[1]):
            return []
        if not match:
            raise ValueError("Expected a literal [project] dependencies array")
        return ast.literal_eval(match[1])
    return tomllib.loads(raw)["project"]["dependencies"]


def generate_cyclonedx_sbom(manifest_path_or_text, manifest_type="auto"):
    """Inventory direct npm or Python declarations. Use inline text or a local manifest path."""
    raw = manifest_path_or_text
    if len(raw) < 240 and "\n" not in raw and not raw.strip().startswith(("{", "[")):
        path = Path(raw)
        if path.name in ("package.json", "pyproject.toml", "requirements.txt") and path.is_file():
            raw = path.read_text(encoding="utf-8-sig")
    kind = manifest_type
    if kind == "auto":
        kind = "package.json" if raw.lstrip().startswith("{") else (
            "pyproject.toml" if re.search(r"(?m)^\s*\[project\]", raw) else "requirements.txt")
    items = {}
    if kind == "package.json":
        data = json.loads(raw)
        deps = {}
        for key in ("devDependencies", "dependencies", "optionalDependencies"):
            deps.update(data.get(key, {}))
        rows = deps.items()
        eco = "npm"
    elif kind in ("requirements.txt", "pyproject.toml"):
        eco = "pypi"
        rows = []
        for line in (raw.splitlines() if kind == "requirements.txt" else project_dependencies(raw)):
            line = line.split("#")[0].split(";")[0].strip()
            if not line:
                continue
            match = re.fullmatch(r"([\w.-]+)(?:\[[^]]+\])?\s*((?:[<>=!~].*)?)", line)
            if not match:
                raise ValueError("Unsupported requirement")
            rows.append((re.sub("[-_.]+", "-", match[1]).lower(), match[2]))
    else:
        raise ValueError("Unsupported manifest type")
    for name, spec in rows:
        if not re.fullmatch(r"(?:@[\w.-]+/)?[\w.-]+", name):
            raise ValueError("Invalid package name")
        group, _, base = name.rpartition("/")
        purl = f"pkg:{eco}/{quote(name)}"
        component = {"type": "library", "name": base}
        if group:
            component["group"] = group
        exact = re.fullmatch(r"==\s*([\w.+!-]+)" if eco == "pypi" else
                             r"v?(\d+\.\d+\.\d+[\w.+-]*)", spec.strip())
        if exact:
            component["version"] = exact[1]
            purl += "@" + quote(exact[1])
        elif spec:
            component["properties"] = [{"name": "declaredRange", "value": spec}]
        component["purl"] = purl
        items[purl] = component
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "components": list(items.values())}


def utc(value):
    dt = datetime.fromisoformat(value.removesuffix("Z") + ("+00:00" if value.endswith("Z") else ""))
    if dt.tzinfo is None:
        raise ValueError("Provide UTC Z or a numeric offset")
    return dt.astimezone(timezone.utc)


def stamp(dt):
    return dt.isoformat().replace("+00:00", "Z")


def generate_openvex_statement(product_name, cve_id, status, justification="", action_statement=""):
    """Draft one OpenVEX statement. Review evidence before publication."""
    if not product_name.strip() or not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id) or status not in STATUS:
        raise ValueError("Check product, CVE and status")
    if (status == "not_affected" and justification not in JUST) or (justification and status != "not_affected"):
        raise ValueError("Use a standard justification only for not_affected")
    if status == "affected" and not action_statement.strip():
        raise ValueError("Provide an action statement")
    statement = {"products": [{"@id": "urn:product:" + quote(product_name, safe="")}],
                 "vulnerability": {"@id": "https://www.cve.org/CVERecord?id=" + cve_id, "name": cve_id},
                 "status": status}
    if justification:
        statement["justification"] = justification
    if action_statement:
        statement["action_statement"] = action_statement
    return {"@context": "https://openvex.dev/ns/v0.2.0", "@id": uuid.uuid4().urn,
            "author": "CRA SecOps Automated Studio", "timestamp": stamp(datetime.now(timezone.utc)),
            "version": 1, "statements": [statement]}


def build_cra_art14_dossier(product_name, vulnerability_id, awareness_utc, actively_exploited=True,
                            member_states=None, measure_available_utc=None):
    """Article 14(1–2) vulnerability track. Final clock starts at measure availability."""
    start = utc(awareness_utc)
    measure = utc(measure_available_utc) if measure_available_utc else None
    if not isinstance(actively_exploited, bool) or not isinstance(member_states or [], list):
        raise ValueError("Check exploitation flag and member states")
    return dict(product=product_name, vulnerability=vulnerability_id, awareness_utc=stamp(start),
                actively_exploited=actively_exploited, member_states=member_states or [],
                measure_available_utc=stamp(measure) if measure else None,
                channel="ENISA SRP → coordinating CSIRT and ENISA simultaneously",
                deadlines_utc=dict(early_warning=stamp(start+timedelta(hours=24)),
                                   notification=stamp(start+timedelta(hours=72)),
                                   final_report=stamp(measure+timedelta(days=14)) if measure else None)
                if actively_exploited else {},
                checklist={"early_warning": ["Report without undue delay", "Member States of availability if known"],
                           "notification": ["Product and exploitation details", "Measures taken and user actions", "Sensitivity"],
                           "final_report": ["Severity and impact", "Available actor information", "Update or mitigation"],
                           "users": ["Inform impacted users and share corrective steps without undue delay"]})


def diff_sbom_components(old_sbom_json, new_sbom_json):
    """Compare component version sets by ecosystem, group and name."""
    def index(doc):
        if isinstance(doc, str):
            doc = json.loads(doc)
        result = {}
        for c in doc["components"]:
            key = c.get("purl", "").split("/")[0] + "/" + c.get("group", "") + "/" + c["name"]
            value = c.get("version") or next((p["value"] for p in c.get("properties", [])
                                              if p["name"] == "declaredRange"), "?")
            result.setdefault(key, set()).add(value)
        return result
    a, b = index(old_sbom_json), index(new_sbom_json)
    return dict(added=sorted(b.keys()-a.keys()), removed=sorted(a.keys()-b.keys()),
                changed=[dict(component=k, old=sorted(a[k]), new=sorted(b[k]))
                         for k in sorted(a.keys() & b.keys()) if a[k] != b[k]])


TOOLS = {f.__name__: f for f in (generate_cyclonedx_sbom, generate_openvex_statement,
                                  build_cra_art14_dossier, diff_sbom_components)}


def describe(f):
    params = inspect.signature(f).parameters
    props = {k: {"type": "string"} for k in params}
    if "member_states" in props:
        props.update(member_states={"type": "array", "items": {"type": "string"}},
                     actively_exploited={"type": "boolean"})
    if "status" in props:
        props["status"]["enum"] = STATUS
        props["justification"]["enum"] = JUST
    return dict(name=f.__name__, description=f.__doc__, inputSchema=dict(
        type="object", properties=props, additionalProperties=False,
        required=[k for k, v in params.items() if v.default is inspect.Parameter.empty]))


def rpc(req):
    reply = {"jsonrpc": "2.0", "id": req.get("id") if isinstance(req, dict) else None}
    def error(code, message):
        return dict(reply, error=dict(code=code, message=message))
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str):
        return error(-32600, "Invalid Request")
    if "id" not in req:
        return
    method, p = req["method"], req.get("params", {})
    if not isinstance(p, dict):
        return error(-32602, "Invalid params")
    if method == "initialize":
        version = p.get("protocolVersion")
        result = dict(protocolVersion=version if version in ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25") else "2025-06-18",
                      capabilities={"tools": {}}, serverInfo=dict(name="cra-openvex-mcp", version="1.0.0"))
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": list(map(describe, TOOLS.values()))}
    elif method == "tools/call":
        if not isinstance(p.get("name"), str) or p["name"] not in TOOLS:
            return error(-32602, "Unknown tool")
        try:
            output = TOOLS[p["name"]](**p.get("arguments", {}))
            result = dict(content=[dict(type="text", text=json.dumps(output))])
        except Exception as exc:
            result = dict(isError=True, content=[dict(type="text", text=str(exc))])
    else:
        return error(-32601, "Method not found")
    return dict(reply, result=result)


def main():
    parser = argparse.ArgumentParser(description="No arguments starts MCP stdio")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--self-test", action="store_true")
    group.add_argument("--generate-sbom", metavar="MANIFEST")
    group.add_argument("--generate-openvex", nargs=3, metavar=("PRODUCT", "CVE", "STATUS"))
    group.add_argument("--cra-timeline", nargs=3, metavar=("PRODUCT", "CVE", "AWARENESS"))
    group.add_argument("--diff-sbom", nargs=2, metavar=("OLD", "NEW"))
    parser.add_argument("--measure-available-utc")
    parser.add_argument("--justification", default="")
    parser.add_argument("--action-statement", default="")
    a = parser.parse_args()
    try:
        if a.self_test:
            bom = generate_cyclonedx_sbom("demo==1")
            if diff_sbom_components(bom, bom)["changed"] or len(rpc(dict(jsonrpc="2.0", id=1, method="tools/list"))["result"]["tools"]) != 4:
                raise SystemExit(1)
            result = {"self_test": "PASS"}
        elif a.generate_sbom:
            result = generate_cyclonedx_sbom(a.generate_sbom)
        elif a.generate_openvex:
            result = generate_openvex_statement(*a.generate_openvex, a.justification, a.action_statement)
        elif a.cra_timeline:
            result = build_cra_art14_dossier(*a.cra_timeline, measure_available_utc=a.measure_available_utc)
        elif a.diff_sbom:
            result = diff_sbom_components(*(Path(x).read_text() for x in a.diff_sbom))
        else:
            for line in sys.stdin:
                try:
                    reply = rpc(json.loads(line))
                except ValueError:
                    reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
                if reply is not None:
                    print(json.dumps(reply), flush=True)
            return
        print(json.dumps(result, indent=2))
    except (ValueError, KeyError, TypeError, OSError, AttributeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
