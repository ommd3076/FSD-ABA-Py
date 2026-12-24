# RuleCanvas-Py (450-Line Python FastAPI Backend)

Drop-in Python backend (`app.py` + `engine.py` = **450 lines total / 391 non-empty**) serving the exact same editorial brutalist [public/index.html](public/index.html) and connecting to the same MongoDB database (`RuleCanvasDB`).

## Line Count vs JS Backend

| Layer | JS (`RuleCanvas/`) | Python (`RuleCanvas-Py/`) | Reduction |
| :--- | ---: | ---: | ---: |
| Backend + Rule Engine | 1,753 lines | **450 lines** (`app.py` 274 + `engine.py` 176) | **−74%** |
| Unit Tests | 178 lines | **69 lines** (`test_engine.py`) | **−61%** |
| Seed Data | 357 lines (`seed.js`) | `seed.json` (static data file) | Separated |
| Frontend UI | 1,641 lines | Same `public/index.html` (unchanged) | 1:1 drop-in |

## Run

```powershell
cd RuleCanvas-Py
pip install -r requirements.txt
python app.py          # defaults to http://127.0.0.1:3000 (override with $env:PORT)
```

## Test

```powershell
python -m pytest -v    # 7/7 unit tests
```

## Demo Accounts & Parity

- `admin` / `admin123` (`admin`), `student` / `student123` (`user`) — verifies existing Node.js `bcrypt` hashes (`$2b$10$...`).
- Produces identical canonical **SHA-256** version fingerprints as Node.js (`62658ac060e12ac16cc0ce9e964ae3ae2c87c2a9bce476c12a022308cee70d06` for `treasury-aml-wire` v1).
- Keeps all 4 static safety checks (`networkx` BFS + cycle detection, path guard, numeric gap warnings), strict zero-coercion typing, drift simulator, server-side sessions (`visits` counter), RBAC, rate limiting (`429`), validation (`400`), and stateless Bearer JWT.
