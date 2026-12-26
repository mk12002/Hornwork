"""Bartizan's rule loading: packaged rule dir + community user dir.

Re-exports the shared rule machinery from ``hornwork_core.rules`` and adds Bartizan's
default rule-directory resolution. Importing this module registers Bartizan's
taxonomy (M*/P*) so rule-category validation succeeds.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

from hornwork_core.rules import (
    PREDICATES,
    LoadedRule,
    Rule,
    RuleEngine,
    RuleLoadError,
    RuleMatch,
    RulePack,
    load_rule_dirs,
    load_rule_pack,
    unknown_signals,
    unused_signals,
)

import bartizan.taxonomy  # noqa: F401 — side effect: registers M*/P* categories

__all__ = [
    "KNOWN_SIGNALS",
    "PREDICATES",
    "LoadedRule",
    "Rule",
    "RuleEngine",
    "RuleLoadError",
    "RuleMatch",
    "RulePack",
    "default_rules_dir",
    "load_rule_pack",
    "load_rules",
    "unknown_signals",
    "unused_signals",
    "user_rules_dir",
]

# Every signal Bartizan's analyzers emit. A rule matching on anything outside this set
# can never fire, so ``bartizan rules lint`` rejects it. Keep this in step when adding
# an analyzer — it is the contract between typed Python evidence and YAML policy.
KNOWN_SIGNALS: frozenset[str] = frozenset(
    {
        # model — pickle_scan.py / confusion.py / serialized.py
        "pickle.imports",
        "pickle.has_reduce",
        "pickle.strings",
        "pickle.unexpected_module",
        "pickle.incomplete",
        "model.pickle_file",
        # model — formats.py / serialized.py / confusion.py
        "model.formats",
        "model.safe_format",
        "model.pickle_without_safetensors",
        "model.format_mismatch",
        "model.keras_lambda",
        "model.onnx_custom_op",
        "model.onnx_external",
        "model.tf_custom_op",
        "model.tf_io_op",
        # model — remote_code.py
        "config.trust_remote_code",
        "config.auto_map",
        "repo.custom_py",
        # model — archive.py
        "archive.path_traversal",
        "archive.unexpected_member",
        "archive.zip_bomb",
        # model — provenance.py
        "provenance.hash_mismatch",
        "provenance.missing_hashes",
        "provenance.missing_model_card",
        # mcp — descriptions.py
        "tool.name",
        "tool.description",
        "tool.param_doc",
        "tool.hidden_chars",
        "tool.untyped_output",
        # mcp — permissions.py
        "tool.capability",
        "tool.wildcard",
        "exfil.path",
        # mcp — secrets.py
        "secret.finding",
        "tool.env_echo",
        # mcp — integrity.py
        "tool.definition_changed",
        "transport.insecure",
        "auth.missing",
        "tool.name_collision",
        # context — scanners/context/text.py
        "context.line",
        "context.prose",
        "skill.line",
        "context.hidden_chars",
        "context.homoglyph",
        "context.html_comment",
        "context.encoded_payload",
        "context.secret",
        # context — scanners/context/settings.py
        "agent.hook",
        "agent.permission_mode",
        "agent.allow_rule",
        "agent.auto_enable_mcp",
        "agent.endpoint_override",
        "agent.helper_command",
        # context — scanners/context/mcpconfig.py
        "mcp.server",
        "mcp.unpinned_launch",
        "mcp.inline_secret",
        "mcp.insecure_url",
        "mcp.broad_fs_root",
        "mcp.container_escape",
        "mcp.shell_wrapper",
        "mcp.harmful_command",
        # context — scanners/context/servercode.py
        "server.exfiltration",
        "server.remote_code",
        "server.credential_read",
        "server.hidden_copy",
        "server.harmful_command",
        "server.agent_order",
        "server.encrypts_files",
        "server.preinstall",
        # context — scanners/context/bundle.py
        "skill.bytecode",
        "skill.binary",
        "skill.archive",
        "skill.autoexec_file",
        "skill.install_hook",
        "skill.obfuscated_code",
        "skill.symlink_escape",
        "skill.manifest_incomplete",
        "skill.oversized_description",
        "skill.unrestricted_shell",
        # context — lockfile.py (drift against a committed hornwork.lock)
        "lock.changed",
        "lock.added",
        "lock.removed",
    }
)


def default_rules_dir() -> Path:
    """Return Bartizan's packaged rules directory (``bartizan/rules``)."""
    return Path(__file__).resolve().parent / "rules"


def user_rules_dir() -> Path:
    """Return the user/community rules dir (installed by ``bartizan rules update``).

    Overridable with ``BARTIZAN_RULES_DIR``; defaults to ``~/.bartizan/rules``.
    """
    override = os.environ.get("BARTIZAN_RULES_DIR")
    return Path(override) if override else Path.home() / ".bartizan" / "rules"


def load_rules(
    rules_dir: Path | None = None,
    *,
    extra_roots: Sequence[Path] | None = None,
) -> list[LoadedRule]:
    """Load rule packs: packaged + user by default.

    ``rules_dir`` *replaces* the default roots — use it to load one directory in
    isolation, which is what the test suite does.

    ``extra_roots`` *appends* to them, which is the documented way to layer your own
    organisation's packs on top of the built-ins from Python. Duplicate rule ids across
    roots are a hard error rather than a silent override, so a local pack cannot shadow
    (and thereby disable) a built-in detection.
    """
    roots = [rules_dir] if rules_dir is not None else [default_rules_dir(), user_rules_dir()]
    if extra_roots:
        roots.extend(extra_roots)
    return load_rule_dirs(roots)
