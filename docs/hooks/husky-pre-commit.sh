#!/usr/bin/env sh
# Example Husky pre-commit hook (`.husky/pre-commit`) for JS/TS/monorepo target repositories.
# Copy `scripts/generate_repo_graph.py` into your target repo's `scripts/` folder, then paste
# the lines below into `.husky/pre-commit` so `repo-graph.json` stays synced on every commit.

python3 scripts/generate_repo_graph.py --repo . --out repo-graph.json
git add repo-graph.json
