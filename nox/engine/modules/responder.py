"""LLMNR/NBT-NS/mDNS poisoning with Responder and hash parsing.

Windows still broadcasts name resolution requests when DNS fails. Responder
answers them and asks for NTLM authentication, which yields NetNTLM hashes.
NOX runs it in analyze mode by default, parses every captured hash and reports
which protocol and which accounts were exposed.
"""

from __future__ import annotations

import re
from typing import Dict, List

from ..findings import Finding
from ..runner import Command, Result
from .base import Module, ModuleContext

HASH_RE = re.compile(
    r"(NTLMv2-SSP|NTLMv1-SSP|NTLMSSP|NTLMv2|NTLMv1|HTTP\s+NTLMv2|SMB\s+NTLMv2|Kerberos)"
    r"[^\n:]*:\s*([^:\s]+)::([^:]*):([0-9a-fA-F]+):([0-9a-fA-F]+)",
    re.IGNORECASE,
)
USER_RE = re.compile(r"(?:Username|User)\s*:\s*(\S+)", re.IGNORECASE)


def parse_responder_log(text: str) -> List[Dict[str, str]]:
    """Extract protocol, user, domain, challenge and response from Responder logs."""
    hashes: List[Dict[str, str]] = []
    current_user = ""
    for line in text.splitlines():
        user_match = USER_RE.search(line)
        if user_match:
            current_user = user_match.group(1)
        match = HASH_RE.search(line)
        if not match:
            continue
        hashes.append(
            {
                "protocol": re.sub(r"\s+", " ", match.group(1)).upper(),
                "user": match.group(2) or current_user,
                "domain": match.group(3),
                "challenge": match.group(4),
                "response": match.group(5),
            }
        )
    return hashes


def mask(username: str) -> str:
    if not username:
        return "<unknown>"
    if len(username) <= 2:
        return username[0] + "*"
    return username[:2] + "*" * (len(username) - 2)


class ResponderModule(Module):
    name = "responder"
    description = "LLMNR/NBT-NS/mDNS poisoning with Responder"
    feature = "responder"
    requires = ("responder",)

    def plan(self, ctx: ModuleContext) -> List[Command]:
        mode = ctx.options.get("responder_mode", "analyze")
        args = ["responder", "-I", ctx.config.interface]
        if mode == "active":
            args += ["-wdv"]
        else:
            args += ["-A"]
        ctx.log(f"responder: starting in {mode} mode")
        return [Command(args, timeout=ctx.config.limit("capture_seconds"), note=f"responder ({mode})")]

    def interpret(self, ctx: ModuleContext, results: List[Result]) -> List[Finding]:
        if ctx.config.dry_run:
            return []
        text = "\n".join(f"{r.stdout}\n{r.stderr}" for r in results)
        for log in sorted(ctx.output_dir.glob("**/Responder-Session.log")):
            text += "\n" + log.read_text(encoding="utf-8", errors="replace")
            if log.stat().st_size:
                ctx.register_capture("responder-log", log)
        hashes = parse_responder_log(text)
        if not hashes:
            return []
        by_protocol: Dict[str, List[Dict[str, str]]] = {}
        for item in hashes:
            by_protocol.setdefault(item["protocol"], []).append(item)
        findings: List[Finding] = []
        for protocol, items in sorted(by_protocol.items()):
            users = sorted({mask(item["user"]) for item in items})
            findings.append(
                Finding(
                    severity="critical",
                    title=f"{len(items)} {protocol} hash(es) captured by Responder",
                    detail=(
                        "Accounts exposed: "
                        + ", ".join(users[:8])
                        + (" ..." if len(users) > 8 else "")
                        + ". Disable LLMNR and NBT-NS via GPO and enable SMB signing."
                    ),
                    evidence=", ".join(sorted({item["challenge"][:16] for item in items}))[:300],
                )
            )
        if any(item["protocol"].startswith("NTLMv1") for item in hashes):
            findings.append(
                Finding(
                    severity="high",
                    title="NTLMv1 hashes captured (weak protocol)",
                    detail="NTLMv1 falls quickly to rainbow tables. Disable LM/NTLMv1 with a security policy.",
                    evidence="NTLMv1",
                )
            )
        return findings
