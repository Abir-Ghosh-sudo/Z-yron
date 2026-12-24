"""Optional Tree-sitter AST parsing for JavaScript, TypeScript, Java and Go.

The parser is optional at import time so source-only deployments remain usable.
When the parser package is absent, results explicitly report parser_unavailable
rather than silently falling back to regex and claiming AST coverage.
"""
from __future__ import annotations

from typing import Any

LANGUAGES = {
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".ts": "typescript", ".tsx": "tsx", ".java": "java", ".go": "go",
}


def parse_polyglot_ast(path: str, source: str) -> dict[str, Any]:
    suffix = "." + path.rsplit(".", 1)[-1].lower() if "." in path else ""
    language = LANGUAGES.get(suffix)
    if language is None:
        return {"path": path, "language": None, "parser": "unsupported", "parsed": False,
                "node_count": 0, "errors": ["unsupported_language"]}
    if len(source.encode("utf-8")) > 250_000:
        return {"path": path, "language": language, "parser": "tree-sitter",
                "parsed": False, "node_count": 0, "errors": ["source_too_large"]}
    try:
        from tree_sitter_language_pack import get_parser  # type: ignore[import-not-found]
        parser = get_parser(language)
    except (ImportError, LookupError, RuntimeError):
        return {"path": path, "language": language, "parser": "tree-sitter",
                "parsed": False, "node_count": 0, "errors": ["parser_unavailable"]}
    tree = parser.parse(source.encode("utf-8"))
    stack = [tree.root_node]
    count = 0
    error_nodes = 0
    while stack and count <= 200_000:
        node = stack.pop()
        count += 1
        if node.is_error or node.is_missing:
            error_nodes += 1
        stack.extend(node.children)
    if count > 200_000:
        return {"path": path, "language": language, "parser": "tree-sitter",
                "parsed": False, "node_count": 200_000, "errors": ["node_limit_exceeded"]}
    return {"path": path, "language": language, "parser": "tree-sitter",
            "parsed": error_nodes == 0, "node_count": count,
            "syntax_error_nodes": error_nodes, "errors": [] if error_nodes == 0 else ["syntax_errors"]}
