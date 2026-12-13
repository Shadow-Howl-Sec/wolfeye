"""Control-plane web factory; inline data-plane services run separately."""

from app import create_app as create_wolfeye_app


def create_app(config_name=None):
    return create_wolfeye_app(config_name, inline_enabled=False)
