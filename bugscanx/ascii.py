"""
ASCII art headers for BugScanX modules.
"""

from pyfiglet import figlet_format
from rich import print
from rich.panel import Panel
from rich.padding import Padding


def ascii(text: str, font: str = "small"):
    """Display ASCII art header."""
    art = figlet_format(text, font=font)
    print(Padding(Panel.fit(
        f"[bold cyan]{art}[/bold cyan]",
        border_style="cyan"
    ), (0, 0, 1, 2)))
