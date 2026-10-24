from jinja2 import Template


def test_page():
    assert Template("{{ x }}").render(x=1) == "1"
