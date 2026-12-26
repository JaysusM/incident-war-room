# Faster Investigations with `repo-graph.json`

To avoid spending multiple LLM round-trips listing directories and searching files on every incident, target repositories can include a compact **`repo-graph.json`** at the repository root (generated automatically before commit via a Husky or `pre-commit` hook).

## How It Works

1. **Repository Required First:** When a chat message does not name a repository (e.g. `owner/repo`), `incident-warroom` runs **zero** MCP or LLM calls—it saves the message (for up to 15 minutes) and asks which repository to investigate.
   - If the user replies with a short repository answer (e.g. `acme/checkout-service` or `in acme/checkout-service please`), Warroom combines their previous message with that repo and starts investigating.
   - If the user instead asks a brand-new unrelated question that names a repo, Warroom discards the old prompt and investigates the new question cleanly.
2. **Turn-0 Pre-Check:** Once a repository is known, `incident-warroom` checks for `REPO_GRAPH_PATH` (`repo-graph.json` by default) directly inside that repository using the **already-configured read-only VCS MCP** (cached in memory for `REPO_GRAPH_CACHE_TTL_SECONDS`). No extra URL or auth token is required.
3. **Query-Scoped Injection:** Top matching files + 1-hop import neighbors are formatted into a token-bounded map (`REPO_GRAPH_MAX_PROMPT_CHARS=4000`), redacted, and injected inside `<untrusted_data source="repo_graph">` so the agent jumps straight to `get_file_contents` on target files.
4. **Graceful Fallback & Protected Path:** Missing graphs fall back silently to normal dynamic MCP exploration. `repo-graph.json` and `.warroom/*` are protected in `PROTECTED_PATH_PATTERNS` so bot-proposed PRs/MRs can never modify them.

## Setting Up a Target Repository

Copy the zero-dependency stdlib generator into your target repo's `scripts/` directory, then wire it into Husky or `pre-commit`:

- **Generator script (stdlib Python):** [scripts/generate_repo_graph.py](../scripts/generate_repo_graph.py)
- **Husky pre-commit hook (JS/TS):** [docs/hooks/husky-pre-commit.sh](hooks/husky-pre-commit.sh)
- **`pre-commit` hook (Python/polyglot):** [docs/hooks/pre-commit-config.yaml](hooks/pre-commit-config.yaml)

You can also run the generator manually at any time:

```bash
python3 scripts/generate_repo_graph.py --repo . --repository owner/repo --out repo-graph.json
```
