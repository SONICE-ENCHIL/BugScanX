"""
Banner display for BugScanX.
"""

from pyfiglet import figlet_format
from rich import print


def banner():
    """Display the BugScanX banner."""
    text = figlet_format("BugScanX", font="slant")
    print(f"[bold cyan]{text}[/bold cyan]")
    print("[bold yellow]All-in-One Bug Host Discovery Tool v2.0[/bold yellow]")
    print("[dim]by Ayan Rajpoot | github.com/SONICE-ENCHIL/BugScanX[/dim]")
    print()
