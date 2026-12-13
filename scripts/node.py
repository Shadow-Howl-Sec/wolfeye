"""Dedicated inline data-plane application factory."""

from app import create_app as create_wolfeye_app


def create_app(config_name=None):
    return create_wolfeye_app(config_name, inline_enabled=True)
