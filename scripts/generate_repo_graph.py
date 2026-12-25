#!/usr/bin/env python3
"""Zero-dependency static repository graph generator for target repositories.

Copy `scripts/generate_repo_graph.py` into a target repository and run it via a Husky
or `pre-commit` hook (see `docs/hooks/`) to keep `repo-graph.json` up to date so
`incident-warroom` can read it before listing or searching the repository.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "target",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".next",
    ".astro",
    ".warroom",
    "coverage",
}

LANGUAGE_BY_EXT = {
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".astro": "astro",
    ".sql": "sql",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".kt": "kotlin",
    ".rb": "ruby",
}

JS_EXPORT_RE = re.compile(
    r"^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|type|interface)\s+([A-Za-z0-9_]+)",
    re.MULTILINE,
)
JS_IMPORT_RE = re.compile(r"""from\s+['"](\.[^'"]+)['"]""")
SQL_OBJ_RE = re.compile(
    r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:TABLE|VIEW)\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_.\"]+)",
    re.IGNORECASE,
)
ROUTE_DECORATOR_RE = re.compile(
    r"\.(get|post|put|patch|delete)\(\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)


def _git_head_sha(repo_root: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        return proc.stdout.strip()
    except Exception:
        return ""


def _parse_python(content: str, rel_path: str, all_paths: set[str]) -> dict[str, Any]:
    symbols: list[str] = []
    routes: list[str] = []
    imports: list[str] = []
    summary = ""
    try:
        tree = ast.parse(content)
        doc = ast.get_docstring(tree)
        if doc:
            summary = doc.splitlines()[0].strip()[:140]
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if not node.name.startswith("_"):
                    symbols.append(node.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                candidate = node.module.replace(".", "/") + ".py"
                for prefix in ("", "src/"):
                    full = f"{prefix}{candidate}"
                    if full in all_paths and full != rel_path:
                        imports.append(full)
                        break
    except SyntaxError:
        pass

    for method, route_path in ROUTE_DECORATOR_RE.findall(content):
        routes.append(f"{method.upper()} {route_path}")

    return {
        "summary": summary,
        "symbols": symbols[:12],
        "routes": routes[:8],
        "imports": sorted(set(imports)),
    }


def _parse_js_ts(content: str, rel_path: str, all_paths: set[str]) -> dict[str, Any]:
    symbols = JS_EXPORT_RE.findall(content)[:12]
    parent = Path(rel_path).parent
    imports: list[str] = []
    for raw_spec in JS_IMPORT_RE.findall(content):
        base = (parent / raw_spec).as_posix()
        for suffix in ("", ".ts", ".tsx", ".js", ".jsx", ".astro", "/index.ts", "/index.js"):
            candidate = os.path.normpath(base + suffix).replace("\\", "/")
            if candidate in all_paths and candidate != rel_path:
                imports.append(candidate)
                break
    first_comment = ""
    for line in content.splitlines()[:5]:
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*")):
            cleaned = stripped.lstrip("/* ").rstrip("*/ ").strip()
            if cleaned:
                first_comment = cleaned[:140]
                break
    return {
        "summary": first_comment,
        "symbols": symbols,
        "routes": [],
        "imports": sorted(set(imports)),
    }


def _parse_sql(content: str) -> dict[str, Any]:
    objects = [m.strip('"') for m in SQL_OBJ_RE.findall(content)][:16]
    return {
        "summary": "SQL schema/views definition",
        "symbols": objects,
        "routes": [],
        "imports": [],
    }


def build_repo_graph(repo_root: Path, repository: str = "") -> dict[str, Any]:
    """Walk `repo_root` and build a compact `repo-graph.json` dictionary."""
    root = repo_root.resolve()
    source_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS and not d.startswith("."))
        for fname in sorted(filenames):
            file_path = Path(dirpath) / fname
            if file_path.suffix.lower() in LANGUAGE_BY_EXT and file_path.name != "repo-graph.json":
                source_files.append(file_path)

    all_rel_paths = {p.relative_to(root).as_posix() for p in source_files}
    nodes: list[dict[str, Any]] = []
    imported_by_map: dict[str, set[str]] = {rel: set() for rel in all_rel_paths}

    for file_path in source_files:
        rel = file_path.relative_to(root).as_posix()
        lang = LANGUAGE_BY_EXT[file_path.suffix.lower()]
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        if lang == "python":
            info = _parse_python(content, rel, all_rel_paths)
        elif lang in {"typescript", "javascript", "astro"}:
            info = _parse_js_ts(content, rel, all_rel_paths)
        elif lang == "sql":
            info = _parse_sql(content)
        else:
            info = {"summary": "", "symbols": [], "routes": [], "imports": []}

        for target in info["imports"]:
            if target in imported_by_map:
                imported_by_map[target].add(rel)

        nodes.append(
            {
                "path": rel,
                "language": lang,
                "summary": info["summary"],
                "symbols": info["symbols"],
                "routes": info["routes"],
                "imports": info["imports"],
                "imported_by": [],
            }
        )

    for node in nodes:
        node["imported_by"] = sorted(imported_by_map.get(node["path"], set()))

    return {
        "schema_version": "1",
        "repository": repository or root.name,
        "commit_sha": _git_head_sha(root),
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "file_count": len(nodes),
        "nodes": nodes,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate compact repo-graph.json for CI/CD.")
    parser.add_argument("--repo", type=Path, default=Path("."), help="Repository root directory")
    parser.add_argument("--repository", type=str, default="", help="owner/repo identifier")
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("repo-graph.json"),
        help="Output path for generated repo-graph.json",
    )
    args = parser.parse_args()

    graph = build_repo_graph(args.repo, repository=args.repository)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {args.out} ({graph['file_count']} files)")


if __name__ == "__main__":
    main()
