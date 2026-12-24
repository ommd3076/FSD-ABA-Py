"""RuleCanvas rule engine: 4-point safety checker, strict evaluator, SHA-256 hash, drift."""
import hashlib, json, math
from datetime import datetime, timezone
import networkx as nx

VALID_OPS = {"eq", "neq", "gt", "gte", "lt", "lte", "in"}
_is_num = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool)
_chk = lambda cid, name, st, msg, bad, det=None: {"id": cid, "name": name, "status": st, "message": msg, "offendingNodeIds": bad, **({"details": det} if det else {})}


def compute_policy_hash(policy: dict) -> str:
    """Canonical SHA-256 digest ignoring visual node (x, y) coordinates."""
    fields = sorted(({"name": f["name"], "type": f["type"], "required": bool(f.get("required", True)), "enumValues": list(f.get("enumValues") or [])}
                     for f in policy.get("fields", [])), key=lambda x: x["name"])
    nodes = sorted(({"id": n["id"], "type": n["type"], "label": n["label"], "config": n.get("config") or {}}
                    for n in policy.get("nodes", [])), key=lambda x: x["id"])
    edges = sorted(({"source": e["source"], "target": e["target"], "port": e["port"]}
                    for e in policy.get("edges", [])), key=lambda x: f"{x['source']}:{x['port']}:{x['target']}")
    raw = json.dumps({"slug": policy.get("slug"), "fields": fields, "nodes": nodes, "edges": edges}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compile_policy_graph(policy: dict) -> dict:
    """4-point O(V+E) static safety checker backed by NetworkX."""
    nodes, edges, fields = list(policy.get("nodes") or []), list(policy.get("edges") or []), list(policy.get("fields") or [])
    node_map, field_map = {n["id"]: n for n in nodes}, {f["name"]: f for f in fields}
    out: dict[str, list] = {n["id"]: [] for n in nodes}
    G = nx.DiGraph()
    G.add_nodes_from(node_map)
    for e in edges:
        if e["source"] in out: out[e["source"]].append(e)
        if e["source"] in node_map and e["target"] in node_map: G.add_edge(e["source"], e["target"])

    # 1. Dead-Rule Detection (BFS reachability from the single Start node)
    starts = [n for n in nodes if n["type"] == "start"]
    if len(starts) != 1:
        dead = _chk("dead_rule_detection", "Dead-Rule Detection", "FAIL", f"Policy must have 1 Start node (found {len(starts)}).", [n["id"] for n in starts])
    else:
        unreach = [n["id"] for n in nodes if n["id"] not in (nx.descendants(G, starts[0]["id"]) | {starts[0]["id"]})]
        dead = _chk("dead_rule_detection", "Dead-Rule Detection", "FAIL" if unreach else "PASS",
                    f"Unreachable node(s): {', '.join(unreach)}" if unreach else f"All {len(nodes)} nodes are reachable from Start.", unreach)

    # 2. Loop Prevention (cycle detection)
    cyc = sorted({nid for c in nx.simple_cycles(G) for nid in c})
    loop = _chk("loop_prevention", "Loop Prevention", "FAIL" if cyc else "PASS",
                f"Circular loop detected: {', '.join(cyc)}" if cyc else "Graph is acyclic (no infinite loops).", cyc)

    # 3. Missing-Path Guard (targets, ports, fields, operators, outcomes)
    reasons, bad = [], set()
    for n in nodes:
        nid, nt, lbl, eo = n["id"], n["type"], n.get("label", n["id"]), out[n["id"]]
        for e in eo:
            if e["target"] not in node_map: bad.add(nid); reasons.append(f'Node "{nid}" targets missing "{e["target"]}".')
        if nt == "start" and sum(e["port"] == "next" for e in eo) != 1:
            bad.add(nid); reasons.append('Start node must have 1 "next" edge.')
        elif nt in ("condition", "logic_group"):
            if sum(e["port"] == "true" for e in eo) != 1 or sum(e["port"] == "false" for e in eo) != 1:
                bad.add(nid); reasons.append(f'"{lbl}" needs 1 "true" and 1 "false" edge.')
            conds = [n.get("config") or {}] if nt == "condition" else list((n.get("config") or {}).get("conditions") or [])
            if not conds: bad.add(nid); reasons.append(f'Logic group "{lbl}" has no conditions.')
            for c in conds:
                if c.get("field") not in field_map: bad.add(nid); reasons.append(f'"{lbl}" uses unknown field "{c.get("field", "")}".')
                if c.get("operator") not in VALID_OPS: bad.add(nid); reasons.append(f'"{lbl}" uses invalid op "{c.get("operator", "")}".')
        elif nt == "outcome":
            if eo: bad.add(nid); reasons.append(f'Outcome "{lbl}" cannot have outgoing edges.')
            if not (n.get("config") or {}).get("outcomeCode"): bad.add(nid); reasons.append(f'Outcome "{lbl}" lacks outcomeCode.')
    if not any(n["type"] == "outcome" for n in nodes): reasons.append("Policy needs at least 1 Outcome node.")
    path_chk = _chk("missing_path_guard", "Missing-Path Guard", "FAIL" if reasons else "PASS",
                    reasons[0] if reasons else "Every decision node has complete true/false paths and valid fields.", sorted(bad), reasons or None)

    # 4. Numeric Threshold Gap Detector (warns on strict > and < missing == boundary)
    num_fields, by_field = {f["name"] for f in fields if f["type"] == "number"}, {}
    for n in nodes:
        cfg = n.get("config") or {}
        for c in ([cfg] if n["type"] == "condition" else (cfg.get("conditions") or [] if n["type"] == "logic_group" else [])):
            v, op, fn = c.get("value"), c.get("operator"), c.get("field")
            if fn in num_fields and op in {"gt", "gte", "lt", "lte", "eq", "neq"} and _is_num(v) and not math.isnan(v):
                by_field.setdefault(fn, []).append((op, v, n["id"]))
    warns, wn = [], set()
    for fn, items in by_field.items():
        incl = [v for op, v, _ in items if op in {"gte", "lte", "eq"}]
        for _, gv, gn in (x for x in items if x[0] == "gt"):
            for _, lv, ln in (x for x in items if x[0] == "lt"):
                if gv == lv and gv not in incl: warns.append(f'Boundary {fn} == {gv} uncovered between ">" and "<".'); wn.update((gn, ln))
                elif lv < gv and len(items) <= 4 and not any(lv <= v <= gv for v in incl): warns.append(f'Interval gap on "{fn}": {lv}..{gv}.'); wn.update((gn, ln))
    gap_chk = _chk("numeric_threshold_gap", "Numeric Threshold Gap Detector", "WARN" if warns else "PASS",
                   warns[0] if warns else "No uncovered numeric threshold gaps detected.", sorted(wn), warns or None)

    checks = [dead, loop, path_chk, gap_chk]
    errs = sum(c["status"] == "FAIL" for c in checks)
    return {"valid": errs == 0, "checks": checks, "summary": {"errors": errs, "warnings": sum(c["status"] == "WARN" for c in checks), "totalChecks": 4},
            "offendingNodeIds": sorted({nid for c in checks for nid in c["offendingNodeIds"]}),
            "compiledAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")}


def validate_input_payload(fields: list, payload) -> list[dict]:
    if not isinstance(payload, dict): return [{"field": "_payload", "message": "Input payload must be a JSON object."}]
    errs = []
    for f in fields:
        name, ft, val = f["name"], f["type"], payload.get(f["name"])
        if val is None or val == "":
            if f.get("required", True): errs.append({"field": name, "message": f'Required field "{name}" ({ft}) is missing.'})
        elif ft == "number" and (not _is_num(val) or not math.isfinite(val)): errs.append({"field": name, "message": f'"{name}" must be a number.'})
        elif ft == "boolean" and not isinstance(val, bool): errs.append({"field": name, "message": f'"{name}" must be a boolean.'})
        elif ft == "enum" and (not isinstance(val, str) or val not in (f.get("enumValues") or [])): errs.append({"field": name, "message": f'"{name}" must be one of {f.get("enumValues") or []}.'})
        elif ft == "string" and not isinstance(val, str): errs.append({"field": name, "message": f'"{name}" must be a string.'})
    return errs


def _eval_cond(c: dict, payload: dict) -> tuple[bool, str]:
    a, b, op = payload.get(c["field"]), c.get("value"), c["operator"]
    eq = (a == b and type(a) is type(b)) if isinstance(a, bool) or isinstance(b, bool) else a == b
    res = {"eq": eq, "neq": not eq, "gt": _is_num(a) and _is_num(b) and a > b, "gte": _is_num(a) and _is_num(b) and a >= b,
           "lt": _is_num(a) and _is_num(b) and a < b, "lte": _is_num(a) and _is_num(b) and a <= b, "in": isinstance(b, list) and a in b}.get(op)
    if res is None: raise ValueError(f'Unsupported operator "{op}"')
    return res, f"{c['field']} ({json.dumps(a)}) {op} {json.dumps(b)} -> {'TRUE' if res else 'FALSE'}"


def evaluate_policy_graph(snapshot: dict, payload: dict) -> dict:
    errs = validate_input_payload(snapshot.get("fields") or [], payload)
    if errs: raise ValueError(" ".join(e["message"] for e in errs))
    nodes, edges = {n["id"]: n for n in snapshot.get("nodes") or []}, {(e["source"], e["port"]): e["target"] for e in snapshot.get("edges") or []}
    cur = next((n for n in nodes.values() if n["type"] == "start"), None)
    if not cur: raise RuntimeError("Policy has no Start node.")
    trace, seen, step = [], set(), 0
    while cur:
        if cur["id"] in seen: raise RuntimeError(f'Circular loop detected at "{cur["id"]}".')
        seen.add(cur["id"]); step += 1; cfg, nt = cur.get("config") or {}, cur["type"]
        if nt == "outcome":
            oc, st = cfg.get("outcomeCode") or cur["label"], cfg.get("decisionStatus") or "APPROVED"
            trace.append({"step": step, "nodeId": cur["id"], "nodeType": nt, "label": cur["label"], "evaluation": None, "portTaken": "terminal", "details": f"{oc} ({st})", "nextNodeId": None})
            return {"outcome": oc, "decisionStatus": st, "stepsCount": step, "trace": trace,
                    "requiresReview": bool(cfg.get("requiresReview", st == "ESCALATED")), "summary": cfg.get("summary") or f"Resolved with {oc}"}
        if nt == "start": passed, port, detail = None, "next", "Evaluation started"
        elif nt == "condition": passed, detail = _eval_cond(cfg, payload); port = "true" if passed else "false"
        else:
            comb = "OR" if cfg.get("combinator") == "OR" else "AND"
            res = [_eval_cond(c, payload) for c in cfg.get("conditions") or []]
            passed = any(r[0] for r in res) if comb == "OR" else all(r[0] for r in res)
            port, detail = ("true" if passed else "false"), f"{comb}({'; '.join(r[1] for r in res)}) -> {'TRUE' if passed else 'FALSE'}"
        nxt = edges.get((cur["id"], port))
        if nxt not in nodes: raise RuntimeError(f'Node "{cur["id"]}" missing "{port}" edge.')
        trace.append({"step": step, "nodeId": cur["id"], "nodeType": nt, "label": cur["label"], "evaluation": passed, "portTaken": port, "details": detail, "nextNodeId": nxt})
        cur = nodes[nxt]
    raise RuntimeError("Evaluation ended without reaching an Outcome node.")


def simulate_policy_drift(baseline: dict, candidate: dict, runs: list) -> dict:
    trans, cases, same, flipped, errors = {}, [], 0, 0, 0
    for i, run in enumerate(runs, 1):
        payload, br, cr, err = run["inputPayload"], None, None, None
        try: br = evaluate_policy_graph(baseline, payload)
        except Exception as e: err = f"Baseline: {e}"
        try: cr = evaluate_policy_graph(candidate, payload)
        except Exception as e: err = f"{err}; Candidate: {e}" if err else f"Candidate: {e}"
        if err or not br or not cr:
            errors += 1
            cases.append({"runId": str(run.get("_id", i)), "inputPayload": payload, "flipped": True, "error": err, "baselineOutcome": (br or {}).get("outcome", "ERROR"),
                          "candidateOutcome": (cr or {}).get("outcome", "ERROR"), "firstDivergence": None, "baselineTrace": (br or {}).get("trace", []), "candidateTrace": (cr or {}).get("trace", [])})
            continue
        is_flip, div, bt, ct = br["outcome"] != cr["outcome"], None, br["trace"], cr["trace"]
        if is_flip:
            flipped += 1; key = f"{br['outcome']} -> {cr['outcome']}"; trans[key] = trans.get(key, 0) + 1
            for s in range(max(len(bt), len(ct))):
                a, b = (bt[s] if s < len(bt) else None), (ct[s] if s < len(ct) else None)
                if not a or not b or a["nodeId"] != b["nodeId"] or a["portTaken"] != b["portTaken"]:
                    div = {"step": s + 1, "baselineNode": (a or {}).get("label", "Ended"), "baselinePort": (a or {}).get("portTaken", "-"),
                           "candidateNode": (b or {}).get("label", "Ended"), "candidatePort": (b or {}).get("portTaken", "-")}
                    break
        else: same += 1
        cases.append({"runId": str(run.get("_id", i)), "inputPayload": payload, "flipped": is_flip, "error": None,
                      "baselineOutcome": br["outcome"], "candidateOutcome": cr["outcome"], "firstDivergence": div, "baselineTrace": bt, "candidateTrace": ct})
    total = len(runs)
    return {"totalReplayed": total, "unchangedCount": same, "flippedCount": flipped, "errorCount": errors,
            "flipRatePercent": round((flipped / total) * 100, 1) if total else 0,
            "transitionMatrix": [{"from": k.split(" -> ")[0], "to": k.split(" -> ")[1], "count": v} for k, v in sorted(trans.items(), key=lambda x: -x[1])], "cases": cases}
