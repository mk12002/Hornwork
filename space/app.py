"""Gradio front end for the Hornwork Space.

Deliberately thin — all presentation logic lives in ``hornwork_demo.py`` so it can be
tested without Gradio installed. This file is layout only.

The skill / CLAUDE.md scan is the first tab: it needs no upload, runs instantly, and shows
the hiding tricks Hornwork sees through. The agent audit shows the thing that makes Hornwork
different from a file scanner — risk that only exists because of how components are wired.
"""

from __future__ import annotations

import gradio as gr

from hornwork_demo import (
    EXAMPLE_CLAUDE_MD,
    EXAMPLE_SKILL,
    scan_context_text,
    EXAMPLE_ASSISTANT,
    EXAMPLE_CLEAN,
    EXAMPLE_DEVOPS,
    EXAMPLE_TRIFECTA,
    audit_agent,
    recommend_agent,
    scan_model,
)

INTRO = """
# 🛡️ Hornwork — security for the AI agent supply chain

An AI agent is assembled from parts you didn't write: a model off the Hub, an MCP server
from a gist, a pile of tools wired into an autonomous loop. Each is a trust boundary — and
a system built entirely from *individually benign* parts can still be dangerous because of
**how they're wired together**.

Hornwork audits that at three levels. This Space demos two of them.

[GitHub](https://github.com/mk12002/Hornwork) ·
[Docs](https://mk12002.github.io/Hornwork/) ·
[Validation](https://github.com/mk12002/Hornwork/blob/main/docs/EMPIRICAL_VALIDATION.md)
"""

AGENT_BLURB = """
### ⚖️ Keepward — scan the assembly

Paste an agent config. Keepward normalizes it into one internal shape — it accepts its own
manifest YAML, an **OpenAI Assistants** payload, a **CrewAI** `agents.yaml`, or an
`.mcp.json` — then builds a capability graph and looks for **source → sink reachability**.

A tool that reads secrets is fine. A tool that sends HTTP is fine. Both in one agent is an
exfiltration path neither has alone, and if the agent *also* reads untrusted content, an
attacker can trigger it by planting instructions on a web page. That's the `A2` finding,
and it escalates to **CRITICAL** when all three are present.
"""

MODEL_BLURB = """
### 🔒 Bartizan — scan the parts

Upload a model artifact. Bartizan disassembles pickle opcodes and reads format headers to
find code-execution payloads, `trust_remote_code`, archive smuggling, and provenance gaps.

**It never unpickles, imports, or executes anything** — which is exactly why it's safe to
point at a file you don't trust. That's also why this public Space can accept your upload
at all. Supported: `.pkl` `.bin` `.pt` `.pth` `.ckpt` `.safetensors` `.onnx` `.h5` `.npy`,
including gzip/zlib-compressed and zip-nested variants.
"""

with gr.Blocks(title="Hornwork — AI agent supply-chain security") as demo:
    gr.Markdown(INTRO)

    with gr.Tabs():
        # ------------------------------------------------------------------ #
        with gr.Tab("📜 Scan a skill / CLAUDE.md"):
            gr.Markdown(
                "Paste a `SKILL.md`, `CLAUDE.md`, `AGENTS.md`, or `.cursorrules`. Hornwork looks for "
                "instructions that hijack the agent, hide actions from you, steal credentials, or "
                "persist — including ones disguised with look-alike letters, invisible characters, "
                "HTML comments, or base64. The text is only read, never executed."
            )
            with gr.Row():
                with gr.Column(scale=1):
                    ctx_name = gr.Dropdown(
                        ["SKILL.md", "CLAUDE.md", "AGENTS.md", ".cursorrules"],
                        value="SKILL.md", label="File type",
                    )
                    ctx_text = gr.Code(value=EXAMPLE_SKILL, language="markdown", lines=18,
                                       label="Paste the file")
                    with gr.Row():
                        gr.Button("Malicious skill").click(
                            lambda: (EXAMPLE_SKILL, "SKILL.md"), outputs=[ctx_text, ctx_name])
                        gr.Button("Normal CLAUDE.md").click(
                            lambda: (EXAMPLE_CLAUDE_MD, "CLAUDE.md"), outputs=[ctx_text, ctx_name])
                    ctx_go = gr.Button("Scan", variant="primary")
                with gr.Column(scale=1):
                    ctx_out = gr.Markdown(scan_context_text(EXAMPLE_SKILL))
            ctx_go.click(scan_context_text, inputs=[ctx_text, ctx_name], outputs=ctx_out)

        # ------------------------------------------------------------------ #
        with gr.Tab("⚖️ Audit an agent"):
            gr.Markdown(AGENT_BLURB)
            with gr.Row():
                with gr.Column(scale=1):
                    config = gr.Code(
                        value=EXAMPLE_TRIFECTA,
                        language="yaml",
                        label="Agent config (YAML or JSON)",
                        lines=20,
                    )
                    with gr.Row():
                        audit_btn = gr.Button("Audit", variant="primary")
                        rec_btn = gr.Button("Harden it")
                    gr.Markdown("**Examples**")
                    with gr.Row():
                        gr.Button("Lethal trifecta", size="sm").click(
                            lambda: EXAMPLE_TRIFECTA, outputs=config
                        )
                        gr.Button("Over-privileged", size="sm").click(
                            lambda: EXAMPLE_DEVOPS, outputs=config
                        )
                    with gr.Row():
                        gr.Button("OpenAI Assistant", size="sm").click(
                            lambda: EXAMPLE_ASSISTANT, outputs=config
                        )
                        gr.Button("Least-privilege", size="sm").click(
                            lambda: EXAMPLE_CLEAN, outputs=config
                        )
                with gr.Column(scale=1):
                    agent_out = gr.Markdown(label="Result")

            audit_btn.click(audit_agent, inputs=config, outputs=agent_out)
            rec_btn.click(recommend_agent, inputs=config, outputs=agent_out)

        # ------------------------------------------------------------------ #
        with gr.Tab("🔒 Scan a model"):
            gr.Markdown(MODEL_BLURB)
            with gr.Row():
                with gr.Column(scale=1):
                    upload = gr.File(label="Model artifact", type="filepath")
                    scan_btn = gr.Button("Scan", variant="primary")
                with gr.Column(scale=1):
                    model_out = gr.Markdown(label="Result")

            scan_btn.click(scan_model, inputs=upload, outputs=model_out)

    gr.Markdown(
        "---\n"
        "Hornwork is a **defensive** security project: it detects and reports risk, and never "
        "weaponizes. Every fixture and example here is benign and inert. "
        "Apache-2.0 · [source](https://github.com/mk12002/Hornwork)"
    )

if __name__ == "__main__":
    demo.launch(theme=gr.themes.Soft())
