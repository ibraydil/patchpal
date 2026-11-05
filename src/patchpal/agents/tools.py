import re
from pathlib import Path

from patchpal.agents.investigate import SYMBOL_PATTERN
from patchpal.agents.safety import wrap_untrusted
from patchpal.files import relative, walk_files
from patchpal.models import Finding
from patchpal.reachability import JS_SUFFIXES

SOURCE_SUFFIXES = {".py"} | JS_SUFFIXES
MAX_MATCHES = 20
MAX_LINE_CHARS = 200
MAX_FILE_BYTES = 1_000_000
EXCERPT_RADIUS = 5


class ReadOnlyTools:
    def __init__(self, repo: Path, finding: Finding):
        self.repo = repo.resolve()
        self.finding = finding

    def all(self) -> list:
        return [self.get_advisory, self.search_repository, self.read_file_excerpt]

    def get_advisory(self) -> dict:
        advisory = self.finding.advisory
        return {
            "package": self.finding.dependency.name,
            "installed_version": self.finding.dependency.version,
            "advisory_id": advisory.id,
            "text": wrap_untrusted("ADVISORY", advisory.summary + "\n\n" + advisory.details),
        }

    def search_repository(self, symbol: str) -> str:
        if not SYMBOL_PATTERN.match(symbol):
            return "Refused: the symbol must be a plain name like yaml.load."
        pattern = re.compile(r"\b" + re.escape(symbol.split(".")[-1]) + r"\b")
        matches = self.find_matches(pattern)
        return wrap_untrusted("SEARCH RESULTS", "\n".join(matches) or "No matches.")

    def read_file_excerpt(self, path: str, line: int) -> str:
        line = int(line)
        file = self.file_inside_repo(path)
        if file is None:
            return "Refused: the path must be a source file inside the repository."
        lines = file.read_text(errors="ignore").splitlines()
        first = max(line - EXCERPT_RADIUS, 1)
        last = min(line + EXCERPT_RADIUS, len(lines))
        excerpt = [f"{number}: {lines[number - 1]}" for number in range(first, last + 1)]
        header = f"{relative(file, self.repo)} lines {first}-{last}"
        return wrap_untrusted("FILE EXCERPT", header + "\n" + "\n".join(excerpt))

    def find_matches(self, pattern: re.Pattern) -> list[str]:
        matches = []
        for path in self.source_files():
            for number, text in enumerate(path.read_text(errors="ignore").splitlines(), start=1):
                if pattern.search(text):
                    code = text.strip()[:MAX_LINE_CHARS]
                    matches.append(f"{relative(path, self.repo)}:{number}: {code}")
                if len(matches) >= MAX_MATCHES:
                    return matches
        return matches

    def source_files(self) -> list[Path]:
        files = (path.resolve() for path in walk_files(self.repo))
        return [file for file in files if self.is_readable_source(file)]

    def file_inside_repo(self, path: str) -> Path | None:
        file = (self.repo / path).resolve()
        return file if self.is_readable_source(file) else None

    def is_readable_source(self, file: Path) -> bool:
        return (
            file.is_relative_to(self.repo)
            and file.is_file()
            and file.suffix in SOURCE_SUFFIXES
            and file.stat().st_size <= MAX_FILE_BYTES
        )
