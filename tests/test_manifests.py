import json

from patchpal.manifests import find_dependencies


def test_reads_pinned_requirements(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "# comment\nPyYAML==5.3\nrequests[socks]==2.19.0 ; python_version > '3'\nflask>=2\n"
    )
    (tmp_path / "requirements-dev.txt").write_text("pytest==6.0.0\n")

    dependencies = {d.name: d for d in find_dependencies(tmp_path)}

    assert set(dependencies) == {"pyyaml", "requests", "pytest"}
    assert dependencies["requests"].version == "2.19.0"
    assert dependencies["pytest"].dev_only
    assert not dependencies["pyyaml"].dev_only


def test_reads_uv_lock_with_dev_group(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "app"\n[dependency-groups]\ndev = ["pytest>=8"]\n'
    )
    (tmp_path / "uv.lock").write_text(
        '[[package]]\nname = "app"\nversion = "0.1.0"\nsource = { editable = "." }\n\n'
        '[[package]]\nname = "jinja2"\nversion = "2.10"\nsource = { registry = "x" }\n\n'
        '[[package]]\nname = "pytest"\nversion = "8.0.0"\nsource = { registry = "x" }\n'
    )

    dependencies = {d.name: d for d in find_dependencies(tmp_path)}

    assert set(dependencies) == {"jinja2", "pytest"}
    assert dependencies["pytest"].dev_only
    assert dependencies["jinja2"].manifest == "uv.lock"


def test_reads_package_lock(tmp_path):
    lock = {
        "packages": {
            "": {"name": "app"},
            "node_modules/lodash": {"version": "4.17.20"},
            "node_modules/@babel/core": {"version": "7.0.0", "dev": True},
            "node_modules/local": {"link": True},
        }
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))

    dependencies = {d.name: d for d in find_dependencies(tmp_path)}

    assert set(dependencies) == {"lodash", "@babel/core"}
    assert dependencies["@babel/core"].dev_only
    assert dependencies["lodash"].ecosystem == "npm"


def test_skips_node_modules_and_virtualenvs(tmp_path):
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "requirements.txt").write_text("django==1.0\n")

    assert find_dependencies(tmp_path) == []


def test_names_are_normalized(tmp_path):
    (tmp_path / "requirements.txt").write_text("Flask_Cors==3.0.0\nzope.event==4.0\n")

    names = [d.name for d in find_dependencies(tmp_path)]

    assert names == ["flask-cors", "zope-event"]
