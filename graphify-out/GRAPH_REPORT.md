# Graph Report - RuleCanvas-Py  (2026-12-24)

## Corpus Check
- 5 files · ~13,735 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 102 nodes · 225 edges · 12 communities (8 shown, 4 thin omitted)
- Extraction: 100% EXTRACTED · 0% INFERRED · 0% AMBIGUOUS
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `bafdeaed`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- ser
- app.py
- Request
- compile_policy_graph
- compute_policy_hash
- BaseModel
- RuleCanvas-Py (450-Line Python FastAPI Backend)
- check_limit
- login
- evaluate_live
- simulate_policy_drift

## God Nodes (most connected - your core abstractions)
1. `compile_policy_graph()` - 16 edges
2. `ser()` - 12 edges
3. `compute_policy_hash()` - 11 edges
4. `get_pol()` - 10 edges
5. `evaluate_policy_graph()` - 10 edges
6. `publish_policy()` - 8 edges
7. `evaluate_live()` - 8 edges
8. `seed_if_empty()` - 7 edges
9. `login()` - 7 edges
10. `compile_policy()` - 7 edges

## Surprising Connections (you probably didn't know these)
- `seed_if_empty()` --calls--> `compile_policy_graph()`  [EXTRACTED]
  app.py → engine.py
- `create_policy()` --calls--> `compile_policy_graph()`  [EXTRACTED]
  app.py → engine.py
- `update_policy()` --calls--> `compile_policy_graph()`  [EXTRACTED]
  app.py → engine.py
- `compile_policy()` --calls--> `compile_policy_graph()`  [EXTRACTED]
  app.py → engine.py
- `compile_policy()` --calls--> `compute_policy_hash()`  [EXTRACTED]
  app.py → engine.py

## Import Cycles
- None detected.

## Communities (12 total, 4 thin omitted)

### Community 0 - "ser"
Cohesion: 0.14
Nodes (15): delete_policy(), error_test(), get_pol(), get_policy(), health(), index(), list_policies(), list_runs() (+7 more)

### Community 2 - "Request"
Cohesion: 0.25
Nodes (10): compile_policy(), drift(), get_session(), logout(), me(), mint_token(), publish_policy(), read_json() (+2 more)

### Community 3 - "compile_policy_graph"
Cohesion: 0.27
Nodes (6): compile_policy_graph(), test_cycle_detected(), test_dead_rule(), test_missing_branch(), test_threshold_gap_warning(), test_valid_graph()

### Community 4 - "compute_policy_hash"
Cohesion: 0.31
Nodes (7): seed_if_empty(), test_draft(), compute_policy_hash(), _eval_cond(), evaluate_policy_graph(), validate_input_payload(), test_strict_types_and_hash()

### Community 5 - "BaseModel"
Cohesion: 0.33
Nodes (5): create_policy(), LoginBody, PolicyCreate, register(), RegisterBody

### Community 6 - "RuleCanvas-Py (450-Line Python FastAPI Backend)"
Cohesion: 0.33
Nodes (5): Demo Accounts & Parity, Line Count vs JS Backend, RuleCanvas-Py (450-Line Python FastAPI Backend), Run, Test

### Community 7 - "check_limit"
Cohesion: 0.40
Nodes (3): check_limit(), log_and_limit(), rate_test()

### Community 10 - "evaluate_live"
Cohesion: 0.67
Nodes (3): EvalBody, evaluate_live(), save_run()

## Knowledge Gaps
- **4 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `compile_policy_graph()` connect `compile_policy_graph` to `ser`, `app.py`, `Request`, `compute_policy_hash`, `BaseModel`, `engine.py`?**
  _High betweenness centrality (0.126) - this node is a cross-community bridge._
- **Should `ser` be split into smaller, more focused modules?**
  _Cohesion score 0.14035087719298245 - nodes in this community are weakly interconnected._
- **Why does `compute_policy_hash()` connect `compute_policy_hash` to `app.py`, `Request`, `compile_policy_graph`, `engine.py`?**
  _High betweenness centrality (0.049) - this node is a cross-community bridge._
- **Should `app.py` be split into smaller, more focused modules?**
  _Cohesion score 0.125 - nodes in this community are weakly interconnected._
- **Why does `evaluate_policy_graph()` connect `compute_policy_hash` to `app.py`, `compile_policy_graph`, `engine.py`, `evaluate_live`, `simulate_policy_drift`?**
  _High betweenness centrality (0.034) - this node is a cross-community bridge._