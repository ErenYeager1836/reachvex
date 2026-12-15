from jinja2 import Environment

env = Environment()
PROFILE = env.from_string("<p>{{ bio | urlize }}</p>")


def render_profile(bio):
    return PROFILE.render(bio=bio)
