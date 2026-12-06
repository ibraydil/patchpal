import logging
import re

from pydantic import BaseModel

from patchpal.agents.llm import LLM
from patchpal.agents.safety import wrap_untrusted
from patchpal.models import Advisory

logger = logging.getLogger("patchpal")

MAX_SYMBOLS = 10
SYMBOL_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")


class VulnerableSymbols(BaseModel):
    symbols: list[str]


def find_vulnerable_symbols(llm: LLM | None, package: str, advisory: Advisory) -> list[str]:
    if llm is None:
        return []
    try:
        result = llm.ask(build_prompt(package, advisory), VulnerableSymbols)
    except Exception as error:
        logger.warning("investigate agent failed, continuing without symbols: %s", error)
        return []
    return accepted_symbols(result.symbols, advisory)


def accepted_symbols(symbols: list[str], advisory: Advisory) -> list[str]:
    advisory_text = advisory.summary + "\n" + advisory.details
    return [
        symbol
        for symbol in symbols[:MAX_SYMBOLS]
        if SYMBOL_PATTERN.match(symbol) and symbol.split(".")[-1] in advisory_text
    ]


def build_prompt(package: str, advisory: Advisory) -> str:
    return (
        f"Package: {package}\n"
        "List the functions, methods or classes of this package that the advisory "
        "says are vulnerable. Use names exactly as they appear in the advisory. "
        "Return an empty list if the advisory does not name any.\n\n"
        + wrap_untrusted("ADVISORY", advisory.summary + "\n\n" + advisory.details)
    )
