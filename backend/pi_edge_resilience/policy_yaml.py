"""Bound work before constructing YAML objects for the policy compiler and baseline probe."""

from __future__ import annotations

from typing import Any

import yaml
from yaml.nodes import MappingNode, Node, SequenceNode

from .errors import PayloadValidationError

_MAX_DEPTH = 24


class _BoundedSafeLoader(yaml.SafeLoader):
    def __init__(self, text: str, max_nodes: int) -> None:
        super().__init__(text)
        self._max_nodes = max_nodes
        self._depth = -1
        self._composed = 0
        self.expanded_nodes = 0

    def compose_node(self, parent: Node | None, index: int | Node | None) -> Node | None:
        self._depth += 1
        self._composed += 1
        try:
            self._check_bounds(self._depth, self._composed)
            return super().compose_node(parent, index)  # type: ignore[arg-type]
        finally:
            self._depth -= 1

    def compose_document(self) -> Node | None:
        node = super().compose_document()
        if node is not None:
            self._check_expanded_tree(node, 0, set())
        return node

    def _check_bounds(self, depth: int, count: int) -> None:
        if depth > _MAX_DEPTH:
            raise PayloadValidationError(f"Policy YAML nesting depth exceeds cap ({_MAX_DEPTH})")
        if count > self._max_nodes:
            raise PayloadValidationError(f"Policy YAML node count exceeds cap ({self._max_nodes})")

    def _check_expanded_tree(self, node: Node, depth: int, active: set[Node]) -> None:
        self.expanded_nodes += 1
        self._check_bounds(depth, self.expanded_nodes)
        if node in active:
            raise PayloadValidationError("Policy YAML contains a recursive alias")
        active.add(node)
        if isinstance(node, MappingNode):
            for key, value in node.value:
                self._check_expanded_tree(key, depth + 1, active)
                self._check_expanded_tree(value, depth + 1, active)
        elif isinstance(node, SequenceNode):
            for child in node.value:
                self._check_expanded_tree(child, depth + 1, active)
        active.remove(node)


def load_bounded_policy_yaml(
    raw_bytes: bytes,
    *,
    max_bytes: int = 131072,
    max_nodes: int = 4000,
) -> tuple[list[dict[Any, Any]], int]:
    if len(raw_bytes) > max_bytes:
        raise PayloadValidationError(f"Policy YAML exceeds cap ({max_bytes} bytes)", status_code=413)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PayloadValidationError("Policy YAML must be valid UTF-8") from exc
    upper = text.upper()
    if "!!python/" in text or "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise PayloadValidationError("Unsafe YAML/XML tag or entity declaration rejected")

    try:
        loader = _BoundedSafeLoader(text, max_nodes)
        try:
            docs = []
            while loader.check_node():
                node = loader.get_node()
                if node is None:
                    break
                doc = loader.construct_document(node)
                if isinstance(doc, dict):
                    docs.append(doc)
        finally:
            loader.dispose()
    except (yaml.YAMLError, ValueError, OverflowError) as exc:
        raise PayloadValidationError("Policy YAML has invalid syntax or unsupported values") from exc
    if not docs:
        raise PayloadValidationError("Policy YAML contains no mapping documents")
    return docs, loader.expanded_nodes
