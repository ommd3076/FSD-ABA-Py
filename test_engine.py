"""Unit tests for RuleCanvas Python engine (pytest)."""
from copy import deepcopy
import pytest
from engine import compile_policy_graph, compute_policy_hash, evaluate_policy_graph, simulate_policy_drift, validate_input_payload

FIELDS = [
    {"name": "amount_usd", "type": "number", "required": True},
    {"name": "sanction_match", "type": "boolean", "required": True},
    {"name": "kyc_tier", "type": "enum", "required": True, "enumValues": ["TIER_1", "TIER_2", "TIER_3"]},
]
POLICY = {
    "slug": "test-policy",
    "fields": FIELDS,
    "nodes": [
        {"id": "start", "type": "start", "label": "Start", "position": {"x": 0, "y": 0}, "config": {}},
        {"id": "n_sanc", "type": "condition", "label": "Sanction?", "position": {"x": 100, "y": 0}, "config": {"field": "sanction_match", "operator": "eq", "value": True}},
        {"id": "n_amt", "type": "condition", "label": "Amt >= 50k", "position": {"x": 200, "y": 100}, "config": {"field": "amount_usd", "operator": "gte", "value": 50000}},
        {"id": "o_blk", "type": "outcome", "label": "Block", "position": {"x": 300, "y": 0}, "config": {"outcomeCode": "BLOCK", "decisionStatus": "BLOCKED", "requiresReview": False}},
        {"id": "o_hld", "type": "outcome", "label": "Hold", "position": {"x": 300, "y": 100}, "config": {"outcomeCode": "HOLD", "decisionStatus": "ESCALATED", "requiresReview": True}},
        {"id": "o_clr", "type": "outcome", "label": "Clear", "position": {"x": 300, "y": 200}, "config": {"outcomeCode": "CLEAR", "decisionStatus": "APPROVED", "requiresReview": False}},
    ],
    "edges": [
        {"id": "e1", "source": "start", "target": "n_sanc", "port": "next"},
        {"id": "e2", "source": "n_sanc", "target": "o_blk", "port": "true"},
        {"id": "e3", "source": "n_sanc", "target": "n_amt", "port": "false"},
        {"id": "e4", "source": "n_amt", "target": "o_hld", "port": "true"},
        {"id": "e5", "source": "n_amt", "target": "o_clr", "port": "false"},
    ],
}

def test_valid_graph():
    r = compile_policy_graph(POLICY)
    assert r["valid"] is True and r["summary"]["errors"] == 0

def test_dead_rule():
    g = deepcopy(POLICY); g["nodes"].append({"id": "orphan", "type": "outcome", "label": "X", "config": {"outcomeCode": "X"}})
    assert compile_policy_graph(g)["checks"][0]["offendingNodeIds"] == ["orphan"]

def test_cycle_detected():
    g = deepcopy(POLICY); g["edges"][4]["target"] = "n_sanc"
    c = compile_policy_graph(g)["checks"][1]
    assert c["status"] == "FAIL" and {"n_sanc", "n_amt"} <= set(c["offendingNodeIds"])

def test_missing_branch():
    g = deepcopy(POLICY); g["edges"] = g["edges"][:-1]
    assert compile_policy_graph(g)["checks"][2]["status"] == "FAIL"

def test_threshold_gap_warning():
    g = deepcopy(POLICY); g["nodes"][2]["config"] = {"field": "amount_usd", "operator": "gt", "value": 50000}
    g["nodes"].append({"id": "n_lt", "type": "condition", "label": "Lt", "config": {"field": "amount_usd", "operator": "lt", "value": 50000}})
    g["edges"][4]["target"] = "n_lt"
    g["edges"] += [{"id": "e6", "source": "n_lt", "target": "o_clr", "port": "true"}, {"id": "e7", "source": "n_lt", "target": "o_hld", "port": "false"}]
    assert compile_policy_graph(g)["checks"][3]["status"] == "WARN"

def test_strict_types_and_hash():
    assert validate_input_payload(FIELDS, {"amount_usd": "50000", "sanction_match": False, "kyc_tier": "TIER_2"})
    assert validate_input_payload(FIELDS, {"amount_usd": True, "sanction_match": False, "kyc_tier": "TIER_2"})
    res = evaluate_policy_graph(POLICY, {"amount_usd": 50000, "sanction_match": False, "kyc_tier": "TIER_2"})
    assert res["outcome"] == "HOLD" and res["stepsCount"] == 4
    moved = deepcopy(POLICY); moved["nodes"][0]["position"] = {"x": 999, "y": 888}
    assert compute_policy_hash(POLICY) == compute_policy_hash(moved)

def test_drift_simulator():
    s = deepcopy(POLICY); s["nodes"][2]["config"]["value"] = 10000
    runs = [{"_id": 1, "inputPayload": {"amount_usd": 5000, "sanction_match": False, "kyc_tier": "TIER_1"}},
            {"_id": 2, "inputPayload": {"amount_usd": 25000, "sanction_match": False, "kyc_tier": "TIER_2"}},
            {"_id": 3, "inputPayload": {"amount_usd": 1000, "sanction_match": True, "kyc_tier": "TIER_1"}}]
    d = simulate_policy_drift(POLICY, s, runs)
    assert d["flippedCount"] == 1 and d["unchangedCount"] == 2 and d["cases"][1]["firstDivergence"]["step"] == 3
