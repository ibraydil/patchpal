import yaml
from jinja2 import Environment


def load_settings(text):
    return yaml.load(text, Loader=yaml.FullLoader)


def render_greeting(name):
    template = Environment().from_string("Hello {{ name }}!")
    return template.render(name=name)
