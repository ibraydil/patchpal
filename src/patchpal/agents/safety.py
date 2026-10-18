import re

MAX_UNTRUSTED_CHARS = 4000
FACT_PATTERN = re.compile(r"CVE-\d{4}-\d+|GHSA(?:-[a-z0-9]{4}){3}|\bP[1-4]\b|\d+(?:\.\d+)*")


def wrap_untrusted(label: str, text: str) -> str:
    clean = text.replace("<<<", "").replace(">>>", "")[:MAX_UNTRUSTED_CHARS]
    return f"<<<UNTRUSTED {label}\n{clean}\nEND UNTRUSTED>>>"


def unknown_facts(text: str, known_facts: set[str]) -> list[str]:
    return [fact for fact in FACT_PATTERN.findall(text) if fact not in known_facts]


def facts_in(*texts: str) -> set[str]:
    return {fact for text in texts for fact in FACT_PATTERN.findall(text)}
