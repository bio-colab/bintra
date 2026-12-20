"""Bintra command-line interface package (command registry and handlers)."""


def print_intro(command, raw):
    """Load delivery templates only when a Markdown report is requested."""
    from .delivery import markdown_intro
    intro = markdown_intro(command, raw)
    if intro:
        print(intro, end="")
