import ast
import re
from pathlib import Path

from patchpal.files import relative, walk_files
from patchpal.models import Dependency, Evidence, Reachability

PYTHON_IMPORT_NAMES = {
    "beautifulsoup4": "bs4",
    "pillow": "PIL",
    "pyjwt": "jwt",
    "python-dateutil": "dateutil",
    "python-jose": "jose",
    "pyyaml": "yaml",
    "scikit-learn": "sklearn",
}
JS_SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}


def find_evidence(repo: Path, dependency: Dependency, symbols: list[str]) -> list[Evidence]:
    short_symbols = {symbol.split(".")[-1] for symbol in symbols}
    module = python_import_name(dependency.name)
    evidence = []
    for path in walk_files(repo):
        if dependency.ecosystem == "PyPI" and path.suffix == ".py":
            evidence += search_python_file(path, relative(path, repo), module, short_symbols)
        elif dependency.ecosystem == "npm" and path.suffix in JS_SUFFIXES:
            evidence += search_js_file(path, relative(path, repo), dependency.name, short_symbols)
    return evidence


def summarize(evidence: list[Evidence]) -> Reachability:
    if any(item.kind == "call" for item in evidence):
        return "vulnerable_code_called"
    if evidence:
        return "package_imported"
    return "no_evidence_found"


def python_import_name(package: str) -> str:
    return PYTHON_IMPORT_NAMES.get(package.lower(), package.lower().replace("-", "_"))


def search_python_file(path: Path, name: str, module: str, symbols: set[str]) -> list[Evidence]:
    source = path.read_text(errors="ignore")
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    imports = PythonImports(module, symbols)
    imports.visit(tree)
    call_lines = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and imports.is_symbol_call(node)
    ]
    lines = source.splitlines()
    found = [(line, "import") for line in imports.lines] + [(line, "call") for line in call_lines]
    return [
        Evidence(file=name, line=line, kind=kind, code=lines[line - 1].strip())
        for line, kind in sorted(found)
    ]


class PythonImports(ast.NodeVisitor):
    def __init__(self, module: str, symbols: set[str]):
        self.module = module
        self.symbols = symbols
        self.package_names: set[str] = set()
        self.symbol_names: set[str] = set()
        self.lines: list[int] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if belongs_to(alias.name, self.module):
                self.package_names.add(alias.asname or alias.name.split(".")[0])
                self.lines.append(node.lineno)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if not node.module or not belongs_to(node.module, self.module):
            return
        self.lines.append(node.lineno)
        for alias in node.names:
            local_name = alias.asname or alias.name
            if alias.name in self.symbols:
                self.symbol_names.add(local_name)
            else:
                self.package_names.add(local_name)

    def is_symbol_call(self, call: ast.Call) -> bool:
        function = call.func
        if isinstance(function, ast.Name):
            return function.id in self.symbol_names
        if isinstance(function, ast.Attribute) and function.attr in self.symbols:
            return root_name(function.value) in self.package_names
        return False


def belongs_to(imported: str, module: str) -> bool:
    return imported == module or imported.startswith(module + ".")


def root_name(node: ast.expr) -> str | None:
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def search_js_file(path: Path, name: str, package: str, symbols: set[str]) -> list[Evidence]:
    lines = path.read_text(errors="ignore").splitlines()
    import_pattern = re.compile(
        r"""(require\(|from\s+|import\s+)['"]""" + re.escape(package) + r"""(/[^'"]*)?['"]"""
    )
    evidence = [
        Evidence(file=name, line=number, kind="import", code=line.strip())
        for number, line in enumerate(lines, start=1)
        if import_pattern.search(line)
    ]
    if not evidence or not symbols:
        return evidence
    call_pattern = re.compile(r"\b(" + "|".join(map(re.escape, sorted(symbols))) + r")\s*\(")
    evidence += [
        Evidence(file=name, line=number, kind="call", code=line.strip())
        for number, line in enumerate(lines, start=1)
        if call_pattern.search(line) and not import_pattern.search(line)
    ]
    return sorted(evidence, key=lambda item: item.line)
