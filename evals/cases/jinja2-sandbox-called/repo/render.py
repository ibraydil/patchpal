from jinja2.sandbox import SandboxedEnvironment


def render(user_template, data):
    env = SandboxedEnvironment()
    return env.from_string(user_template).render(**data)
