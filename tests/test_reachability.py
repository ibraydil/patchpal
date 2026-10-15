from patchpal.models import Dependency
from patchpal.reachability import find_evidence, python_import_name, summarize


def pypi(name):
    return Dependency(name=name, version="1", ecosystem="PyPI", manifest="requirements.txt")


def npm(name):
    return Dependency(name=name, version="1", ecosystem="npm", manifest="package-lock.json")


def test_finds_module_call(tmp_path):
    (tmp_path / "app.py").write_text("import yaml\n\ndata = yaml.load(text)\n")

    evidence = find_evidence(tmp_path, pypi("pyyaml"), ["yaml.load"])

    assert [(e.kind, e.line) for e in evidence] == [("import", 1), ("call", 3)]
    assert evidence[1].code == "data = yaml.load(text)"
    assert summarize(evidence) == "vulnerable_code_called"


def test_finds_call_through_aliases(tmp_path):
    (tmp_path / "a.py").write_text("import yaml as y\ny.load(x)\n")
    (tmp_path / "b.py").write_text("from yaml import load as unsafe\nunsafe(x)\n")

    evidence = find_evidence(tmp_path, pypi("pyyaml"), ["load"])

    assert [(e.file, e.kind) for e in evidence if e.kind == "call"] == [
        ("a.py", "call"),
        ("b.py", "call"),
    ]


def test_import_without_vulnerable_call(tmp_path):
    (tmp_path / "app.py").write_text("import yaml\nyaml.safe_load(x)\n")

    evidence = find_evidence(tmp_path, pypi("pyyaml"), ["load"])

    assert summarize(evidence) == "package_imported"


def test_same_name_from_other_module_is_not_a_call(tmp_path):
    (tmp_path / "app.py").write_text("import json\nimport yaml\njson.load(f)\n")

    evidence = find_evidence(tmp_path, pypi("pyyaml"), ["load"])

    assert summarize(evidence) == "package_imported"


def test_no_evidence(tmp_path):
    (tmp_path / "app.py").write_text("print('hi')\n")
    (tmp_path / "broken.py").write_text("def (:\n")

    assert summarize(find_evidence(tmp_path, pypi("pyyaml"), ["load"])) == "no_evidence_found"


def test_import_names_for_known_packages():
    assert python_import_name("PyYAML") == "yaml"
    assert python_import_name("typing-extensions") == "typing_extensions"


def test_finds_js_require_and_call(tmp_path):
    (tmp_path / "index.js").write_text(
        "const _ = require('lodash');\n_.template(userInput);\nconst x = 1;\n"
    )

    evidence = find_evidence(tmp_path, npm("lodash"), ["template"])

    assert [(e.kind, e.line) for e in evidence] == [("import", 1), ("call", 2)]


def test_finds_js_es_module_import(tmp_path):
    (tmp_path / "main.ts").write_text("import merge from 'lodash/merge';\n")

    evidence = find_evidence(tmp_path, npm("lodash"), [])

    assert summarize(evidence) == "package_imported"


def test_js_call_without_import_is_ignored(tmp_path):
    (tmp_path / "index.js").write_text("template(x);\n")

    assert find_evidence(tmp_path, npm("lodash"), ["template"]) == []
