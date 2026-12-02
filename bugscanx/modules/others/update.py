"""
Update module for BugScanX.
"""

import subprocess
import sys
from rich import print
from rich.panel import Panel
from rich.prompt import Confirm


def main():
    """Check for updates and update BugScanX."""
    print(Panel.fit(
        "[bold cyan]BugScanX Update[/bold cyan]",
        border_style="cyan"
    ))

    print("\n[bold]Current Installation:[/bold]")
    print("  Source: GitHub (SONICE-ENCHIL/BugScanX)")
    print("  Installation: pip install -e .")

    print("\n[bold]Update Options:[/bold]")
    print("  [1] Git pull (development)")
    print("  [2] Reinstall package")
    print("  [3] Check latest version")
    print("  [0] Back")

    choice = input("\nChoice: ").strip()

    if choice == "0":
        return

    try:
        if choice == "1":
            print("\n[cyan]Pulling latest changes...[/cyan]")
            result = subprocess.run(
                ["git", "pull"],
                capture_output=True,
                text=True,
                cwd="."
            )
            if result.returncode == 0:
                print("[green]Successfully updated![/green]")
                print(result.stdout)
            else:
                print("[red]Update failed:[/red]")
                print(result.stderr)

        elif choice == "2":
            print("\n[cyan]Reinstalling package...[/cyan]")
            result = subprocess.run(
                [sys.executable, "-m", "pip", "install", "-e", ".", "--upgrade"],
                capture_output=True,
                text=True,
            )
            if result.returncode == 0:
                print("[green]Successfully reinstalled![/green]")
            else:
                print("[red]Reinstall failed:[/red]")
                print(result.stderr)

        elif choice == "3":
            print("\n[cyan]Checking for updates...[/cyan]")
            result = subprocess.run(
                ["git", "fetch", "origin"],
                capture_output=True,
                text=True,
            )
            if result.returncode == 0:
                # Check if behind
                result = subprocess.run(
                    ["git", "status", "-uno"],
                    capture_output=True,
                    text=True,
                )
                print(result.stdout)
            else:
                print("[red]Failed to check updates[/red]")

    except Exception as e:
        print(f"[red]Error: {e}[/red]")

    input("\nPress Enter to continue...")
