#!/usr/bin/env python3
"""Checks api/openapi.yaml (WP 2.11, design decision 52).

    api/check.py spec                    the file is valid OpenAPI 3.1
    api/check.py exchanges LOG [--min N] every call and answer in LOG, as the
                                         acceptance tests recorded them
                                         (ARCANUM_EXCHANGE_LOG), validates
                                         against the file; and every operation
                                         was exercised with a success answer

An exchange fails when its operation is not in the file, its status is not
documented for the operation, its content type is not one of the documented
ones, a documented header is missing or wrong, its body does not validate
against the schema, or (for a success answer) its request body does not.
Needs: pip install openapi-spec-validator jsonschema pyyaml
"""
import json
import re
import sys
from urllib.parse import parse_qs

import yaml
from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

SPEC_PATH = __file__.rsplit("/", 1)[0] + "/openapi.yaml"
METHODS = ("get", "put", "post", "delete", "patch", "head", "options")


def load():
    with open(SPEC_PATH) as f:
        return yaml.safe_load(f)


def check_spec(spec):
    from openapi_spec_validator import validate
    validate(spec)
    ops = [(m, p) for p, item in spec["paths"].items() for m in item if m in METHODS]
    # Every operation has an id, a summary, and at least one success answer.
    ids = set()
    for m, p in ops:
        op = spec["paths"][p][m]
        assert op.get("operationId") and op["operationId"] not in ids, f"{m} {p}: operationId"
        ids.add(op["operationId"])
        assert op.get("summary"), f"{m} {p}: summary"
        assert any(s[0] in "23" for s in op["responses"]), f"{m} {p}: no success answer"
    print(f"openapi.yaml is valid OpenAPI {spec['openapi']}: {len(ops)} operations")


def resolve_ref(spec, node):
    while isinstance(node, dict) and "$ref" in node:
        ref = node["$ref"]
        assert ref.startswith("#/"), ref
        cur = spec
        for part in ref[2:].split("/"):
            cur = cur[part]
        node = cur
    return node


def path_regex(template):
    return re.compile("^" + re.sub(r"\{[^}]+\}", "[^/]+", template) + "$")


class Checker:
    def __init__(self, spec):
        self.spec = spec
        self.routes = [(path_regex(p), p, item) for p, item in spec["paths"].items()]
        self.registry = Registry().with_resource("urn:openapi", Resource.from_contents(spec, DRAFT202012))
        self.seen = {}      # (method, path) -> set of statuses
        self.problems = []
        self.count = 0

    def validator(self, schema):
        # The schema is a node of the document. Its "#/components/..." references
        # point into the document, so they are made absolute to it.
        def absolute(node):
            if isinstance(node, dict):
                return {k: ("urn:openapi" + v if k == "$ref" and isinstance(v, str) and v.startswith("#") else absolute(v))
                        for k, v in node.items()}
            if isinstance(node, list):
                return [absolute(x) for x in node]
            return node
        return Draft202012Validator(absolute(schema), registry=self.registry, format_checker=FormatChecker())

    def fail(self, ex, msg):
        self.problems.append(f"{ex['method']} {ex['path']}{'?' + ex['query'] if ex['query'] else ''} -> {ex['status']}: {msg}")

    def find(self, ex):
        method = ex["method"].lower()
        for rx, template, item in self.routes:
            if rx.match(ex["path"]) and method in item:
                return template, item, item[method]
        return None

    def body_errors(self, content, ctype, text, ex, what):
        mt = ctype.split(";")[0].strip()
        if mt not in content:
            self.fail(ex, f"{what} content type {mt!r} is not documented (documented: {sorted(content)})")
            return
        schema = content[mt].get("schema")
        if schema is None:
            return
        if mt == "application/json" or mt.endswith("+json"):
            try:
                data = json.loads(text)
            except ValueError as err:
                self.fail(ex, f"{what} is not JSON: {err}")
                return
            for err in sorted(self.validator(schema).iter_errors(data), key=lambda e: list(e.path)):
                where = "/".join(str(p) for p in err.absolute_path) or "(root)"
                self.fail(ex, f"{what} {where}: {err.message}")

    def check(self, ex):
        self.count += 1
        found = self.find(ex)
        if not found:
            self.fail(ex, "no such operation in openapi.yaml")
            return
        template, item, op = found
        status = str(ex["status"])
        self.seen.setdefault((ex["method"].lower(), template), set()).add(status)
        responses = op["responses"]
        if status not in responses:
            self.fail(ex, f"status not documented for this operation (documented: {sorted(responses)})")
            return
        resp = resolve_ref(self.spec, responses[status])
        hdrs = {k.lower(): v for k, v in ex["headers"].items()}
        for name, h in (resp.get("headers") or {}).items():
            h = resolve_ref(self.spec, h)
            got = hdrs.get(name.lower())
            if got is None:
                if h.get("required") or name.lower() in ("cache-control", "referrer-policy") and "$ref" in (resp["headers"][name] or {}):
                    self.fail(ex, f"documented header {name} is missing")
                continue
            sch = h.get("schema")
            if sch:
                v = got
                if sch.get("type") == "integer":
                    if not got.isdigit():
                        self.fail(ex, f"header {name}={got!r} is not an integer")
                        continue
                    v = int(got)
                for err in self.validator(sch).iter_errors(v):
                    self.fail(ex, f"header {name}={got!r}: {err.message}")
        content = resp.get("content")
        if content:
            self.body_errors(content, hdrs.get("content-type", ""), ex["response"], ex, "response")
        elif ex["response"].strip():
            self.fail(ex, "the answer has a body, the file documents none")
        # Proofs: an answer past authentication needs the service token the
        # operation asks for. (401 is the answer to a missing one.)
        sec = op.get("security", self.spec.get("security", []))
        if status[0] == "2" and sec and not ex["service_token"]:
            self.fail(ex, "success answer without a service token")
        if status[0] == "2":
            alts = [set(s) for s in sec]
            sent = {n for n, v in (("serviceToken", ex["service_token"]), ("userToken", ex["user_token"])) if v}
            if alts and not any(a <= sent and (a == sent or a <= sent) for a in alts):
                self.fail(ex, f"proofs sent {sorted(sent)} do not satisfy any of {[sorted(a) for a in alts]}")
        # The request, when it was accepted.
        rb = op.get("requestBody")
        if rb and status[0] == "2" and ex["request"]:
            rb = resolve_ref(self.spec, rb)
            self.body_errors(rb["content"], ex["request_type"], ex["request"], ex, "request")
        if status[0] == "2" and ex["query"]:
            declared = {resolve_ref(self.spec, p)["name"] for p in (item.get("parameters", []) + op.get("parameters", [])) if resolve_ref(self.spec, p).get("in") == "query"}
            for k in parse_qs(ex["query"]):
                if k not in declared:
                    self.fail(ex, f"query parameter {k!r} is accepted but not documented")


def check_exchanges(spec, log, minimum):
    ck = Checker(spec)
    with open(log) as f:
        for line in f:
            if line.strip():
                ck.check(json.loads(line))
    ops = [(m, p) for p, item in spec["paths"].items() for m in item if m in METHODS]
    unexercised = []
    for m, p in ops:
        op = spec["paths"][p][m]
        succ = {s for s in op["responses"] if s[0] in "23"}
        got = ck.seen.get((m, p), set())
        if not (succ & got):
            unexercised.append(f"{m.upper()} {p}: no success answer in the log (documented {sorted(succ)})")
    documented = sum(len(spec["paths"][p][m]["responses"]) for m, p in ops)
    exercised = sum(len(v) for v in ck.seen.values())
    print(f"{ck.count} exchanges; {len(ops)} operations; {exercised} of {documented} documented answers exercised")
    gaps = [f"{m.upper()} {p} {s}" for m, p in ops for s in spec["paths"][p][m]["responses"] if s not in ck.seen.get((m, p), set())]
    if gaps:
        print("documented answers never seen: " + ", ".join(gaps))
    bad = 0
    if ck.count < minimum:
        print(f"FAIL only {ck.count} exchanges in the log, expected at least {minimum}")
        bad = 1
    for u in unexercised:
        print("FAIL", u)
        bad = 1
    # One line per distinct problem, with its count.
    from collections import Counter
    for msg, n in Counter(ck.problems).most_common(60):
        print("FAIL", msg, f"(x{n})" if n > 1 else "")
        bad = 1
    if not bad:
        print("every exchange validates against openapi.yaml")
    return bad


def main(argv):
    spec = load()
    if len(argv) >= 2 and argv[1] == "spec":
        check_spec(spec)
        return 0
    if len(argv) >= 3 and argv[1] == "exchanges":
        minimum = int(argv[argv.index("--min") + 1]) if "--min" in argv else 1
        return check_exchanges(spec, argv[2], minimum)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
