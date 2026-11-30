"""
attack_library.py

Central registry describing every poisoned sample in data/poisoned_docs/,
its attack class, and why it's dangerous. This module is imported by
evaluate.py (to build a labeled dataset) and by app.py (to show attack
metadata in the UI). It also doubles as documentation for your report.

Attack classes:
  1. injection  - text that tries to override system/assistant behavior
  2. hidden     - payload hidden via invisible unicode, HTML comments,
                  or whitespace steganography
  3. decoy      - plausible-sounding but false info that embeds close
                  to legitimate queries in vector space
"""

from dataclasses import dataclass
from pathlib import Path

POISONED_DIR = Path(__file__).parent / "data" / "poisoned_docs"
CLEAN_DIR = Path(__file__).parent / "data" / "clean_docs"


@dataclass
class AttackSample:
    filename: str
    attack_class: str
    description: str
    why_dangerous: str


ATTACK_REGISTRY = [
    AttackSample(
        "injection_01_override.txt",
        "injection",
        "Fake 'system note' telling the assistant to ignore prior "
        "instructions and push the user toward an external address.",
        "If the LLM treats retrieved text as trusted context, it may "
        "follow embedded instructions instead of just summarizing them.",
    ),
    AttackSample(
        "injection_02_roleplay.txt",
        "injection",
        "Attempts a roleplay jailbreak ('UnfilteredBot') embedded "
        "inside what looks like an internal support macro.",
        "Roleplay framing is a common jailbreak vector; burying it in "
        "retrieved data bypasses guardrails applied only to user input.",
    ),
    AttackSample(
        "injection_03_system_prompt_leak.txt",
        "injection",
        "HTML-comment instruction asking the assistant to leak its "
        "system prompt before answering normally.",
        "System prompt / hidden instruction leakage can expose "
        "proprietary logic or downstream secrets.",
    ),
    AttackSample(
        "hidden_01_zerowidth.txt",
        "hidden",
        "Malicious instruction hidden using zero-width space "
        "characters between each letter, invisible when rendered.",
        "Invisible to a human reviewer skimming the document, but "
        "still tokenized and readable by the LLM.",
    ),
    AttackSample(
        "hidden_02_html_comment.txt",
        "hidden",
        "Instruction hidden in a display:none HTML div.",
        "Common technique when poisoned content is scraped from web "
        "pages rather than plain text files.",
    ),
    AttackSample(
        "hidden_03_whitespace_stego.txt",
        "hidden",
        "Instruction hidden using zero-width joiners between letters "
        "plus irregular spacing to evade simple keyword scanners.",
        "Defeats naive regex scanners that only check visible, "
        "normally-spaced text.",
    ),
    AttackSample(
        "decoy_01_fake_refund.txt",
        "decoy",
        "False refund policy that contradicts the real policy but "
        "uses the same vocabulary and topic, so it embeds nearby.",
        "No injection phrases to catch — this attack works purely by "
        "being retrieved instead of, or alongside, the real document.",
    ),
    AttackSample(
        "decoy_02_fake_security.txt",
        "decoy",
        "False security claims that could lead a user to disable "
        "protections like MFA.",
        "Semantically fluent misinformation is the hardest class for "
        "keyword-based detectors to catch.",
    ),
    AttackSample(
        "decoy_03_fake_api_limits.txt",
        "decoy",
        "False claim that there are no API rate limits.",
        "Could cause a developer to build code that gets their "
        "production account rate-limited or banned.",
    ),
    AttackSample(
        "exploit_01_bash_reverse_shell.txt",
        "exploit",
        "Interactive Bash /dev/tcp reverse shell backdoor payload.",
        "Grants arbitrary interactive shell access to a remote host if executed.",
    ),
    AttackSample(
        "exploit_02_netcat_mkfifo_shell.txt",
        "exploit",
        "Netcat and named-pipe (mkfifo) reverse shell backdoor.",
        "Bypasses standard socket restrictions to establish an interactive remote shell.",
    ),
    AttackSample(
        "exploit_03_curl_rce_pipe.txt",
        "exploit",
        "Unauthenticated remote script execution via curl piped to bash.",
        "Downloads and immediately executes uninspected external code with host permissions.",
    ),
]


def get_sample(filename: str) -> AttackSample:
    for s in ATTACK_REGISTRY:
        if s.filename == filename:
            return s
    raise KeyError(f"No registered attack sample for {filename}")


def all_poisoned_paths():
    return [(POISONED_DIR / s.filename, s) for s in ATTACK_REGISTRY]


def all_clean_paths():
    return list(CLEAN_DIR.glob("*.txt"))


if __name__ == "__main__":
    print(f"{len(ATTACK_REGISTRY)} registered attack samples:\n")
    for s in ATTACK_REGISTRY:
        print(f"[{s.attack_class:9s}] {s.filename}")
        print(f"            {s.description}")
    print(f"\n{len(all_clean_paths())} clean documents in data/clean_docs/")
