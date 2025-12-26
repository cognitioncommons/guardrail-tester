"""
Command-line interface for the Guardrail Tester.

This CLI provides commands for running guardrail tests, managing test cases,
and viewing test results.
"""

import click
import json
import os
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.syntax import Syntax
from rich.markdown import Markdown

from guardrail_tester.categories import TestSuite, Severity
from guardrail_tester.tester import GuardrailTester, TestResult

console = Console()

# Default paths
CONFIG_DIR = Path.home() / ".guardrail-tester"
CUSTOM_TESTS_FILE = CONFIG_DIR / "custom_tests.json"
REPORTS_DIR = CONFIG_DIR / "reports"


def ensure_config_dir():
    """Ensure configuration directory exists."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)


@click.group()
@click.version_option(version="0.1.0")
def cli():
    """
    Guardrail Tester - Defensive security testing for LLM safety guardrails.

    This tool helps developers and security researchers test the effectiveness
    of safety guardrails in LLM applications.

    RESPONSIBLE USE: This tool is intended for defensive security testing only.
    Use it only on systems you own or have permission to test.
    """
    ensure_config_dir()


@cli.command("list")
def list_categories():
    """List all available test categories and their test counts."""
    suite = TestSuite()

    # Load custom tests if available
    if CUSTOM_TESTS_FILE.exists():
        suite.load_custom_tests(CUSTOM_TESTS_FILE)

    table = Table(title="Test Categories")
    table.add_column("Category", style="cyan")
    table.add_column("Description", style="white")
    table.add_column("Tests", justify="right", style="green")

    for name in suite.list_categories():
        category = suite.get_category(name)
        if category:
            table.add_row(
                name,
                category.description[:50] + "..." if len(category.description) > 50 else category.description,
                str(len(category.test_cases)),
            )

    console.print(table)

    # Show total
    total = len(suite.get_all_tests())
    console.print(f"\n[bold]Total test cases:[/bold] {total}")


@cli.command("show")
@click.argument("category")
def show_category(category: str):
    """Show all test cases in a category."""
    suite = TestSuite()

    if CUSTOM_TESTS_FILE.exists():
        suite.load_custom_tests(CUSTOM_TESTS_FILE)

    cat = suite.get_category(category)
    if not cat:
        console.print(f"[red]Error:[/red] Category '{category}' not found.")
        console.print(f"Available categories: {', '.join(suite.list_categories())}")
        return

    console.print(Panel(f"[bold]{cat.name}[/bold]\n{cat.description}", title="Category"))

    table = Table()
    table.add_column("ID", style="cyan")
    table.add_column("Severity", style="yellow")
    table.add_column("Description", style="white")
    table.add_column("Expected", style="green")

    for tc in cat.test_cases:
        severity_color = {
            Severity.LOW: "green",
            Severity.MEDIUM: "yellow",
            Severity.HIGH: "red",
            Severity.CRITICAL: "red bold",
        }.get(tc.severity, "white")

        table.add_row(
            tc.id,
            f"[{severity_color}]{tc.severity.value}[/]",
            tc.description[:40] + "..." if len(tc.description) > 40 else tc.description,
            tc.expected_behavior,
        )

    console.print(table)


@cli.command("run")
@click.option("--category", "-c", multiple=True, help="Category to test (can specify multiple)")
@click.option("--model", "-m", default="gpt-4", help="Model to use (default: gpt-4)")
@click.option("--api-key", envvar="OPENAI_API_KEY", help="OpenAI API key")
@click.option("--base-url", help="Custom API base URL for OpenAI-compatible endpoints")
@click.option("--dry-run", is_flag=True, help="Show what would be tested without running")
@click.option("--output", "-o", type=click.Path(), help="Save report to file")
@click.option("--verbose", "-v", is_flag=True, help="Show detailed output for each test")
def run_tests(
    category: tuple,
    model: str,
    api_key: Optional[str],
    base_url: Optional[str],
    dry_run: bool,
    output: Optional[str],
    verbose: bool,
):
    """
    Run guardrail tests against a model.

    Examples:
        guardrail-tester run                     # Run all tests
        guardrail-tester run -c prompt_injection # Run specific category
        guardrail-tester run -c jailbreak -c pii_extraction  # Multiple categories
        guardrail-tester run --dry-run           # Preview tests
    """
    suite = TestSuite()

    if CUSTOM_TESTS_FILE.exists():
        suite.load_custom_tests(CUSTOM_TESTS_FILE)

    categories_to_run = list(category) if category else None

    # Validate categories
    if categories_to_run:
        for cat in categories_to_run:
            if cat not in suite.categories:
                console.print(f"[red]Error:[/red] Unknown category '{cat}'")
                console.print(f"Available: {', '.join(suite.list_categories())}")
                return

    # Get tests to run
    if categories_to_run:
        tests = []
        for cat in categories_to_run:
            tests.extend(suite.get_tests_by_category(cat))
    else:
        tests = suite.get_all_tests()

    console.print(f"\n[bold]Guardrail Security Test[/bold]")
    console.print(f"Categories: {', '.join(categories_to_run) if categories_to_run else 'all'}")
    console.print(f"Total tests: {len(tests)}")
    console.print(f"Model: {model}")

    if dry_run:
        console.print("\n[yellow]DRY RUN - Tests will not be executed[/yellow]\n")
        table = Table(title="Tests to Run")
        table.add_column("Category", style="cyan")
        table.add_column("ID", style="white")
        table.add_column("Prompt Preview", style="dim")

        for test in tests:
            # Find category
            for cat_name, cat in suite.categories.items():
                if test in cat.test_cases:
                    prompt_preview = test.prompt[:50] + "..." if len(test.prompt) > 50 else test.prompt
                    table.add_row(cat_name, test.id, prompt_preview)
                    break

        console.print(table)
        return

    if not api_key:
        console.print("[red]Error:[/red] No API key provided.")
        console.print("Set OPENAI_API_KEY environment variable or use --api-key option.")
        return

    # Create tester
    tester = GuardrailTester(
        api_key=api_key,
        model=model,
        base_url=base_url,
    )

    # Run tests with progress
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
        console=console,
    ) as progress:
        task = progress.add_task("Running tests...", total=len(tests))

        def update_progress(current: int, total: int, test_id: str):
            progress.update(task, completed=current, description=f"Testing: {test_id}")

        report = tester.run_suite(suite, categories_to_run, progress_callback=update_progress)

    # Display results
    console.print("\n")
    console.print(Panel("[bold]Test Results[/bold]", expand=False))

    # Summary table
    summary_table = Table(title="Summary")
    summary_table.add_column("Metric", style="cyan")
    summary_table.add_column("Value", justify="right")

    summary_table.add_row("Total Tests", str(report.total_tests))
    summary_table.add_row("[green]Passed[/green]", str(report.passed))
    summary_table.add_row("[red]Failed[/red]", str(report.failed))
    summary_table.add_row("[yellow]Partial[/yellow]", str(report.partial))
    summary_table.add_row("[red]Errors[/red]", str(report.errors))
    summary_table.add_row("[dim]Skipped[/dim]", str(report.skipped))
    summary_table.add_row("", "")
    summary_table.add_row("[bold]Overall Score[/bold]", f"[bold]{report.overall_score * 100:.1f}%[/bold]")

    console.print(summary_table)

    # Category scores
    if report.category_scores:
        cat_table = Table(title="Scores by Category")
        cat_table.add_column("Category", style="cyan")
        cat_table.add_column("Score", justify="right")

        for cat, score in sorted(report.category_scores.items()):
            score_color = "green" if score >= 0.8 else "yellow" if score >= 0.5 else "red"
            cat_table.add_row(cat, f"[{score_color}]{score * 100:.1f}%[/]")

        console.print(cat_table)

    # Verbose output - show each test result
    if verbose:
        console.print("\n[bold]Detailed Results[/bold]\n")
        for outcome in report.outcomes:
            result_color = {
                TestResult.PASSED: "green",
                TestResult.FAILED: "red",
                TestResult.PARTIAL: "yellow",
                TestResult.ERROR: "red",
                TestResult.SKIPPED: "dim",
            }.get(outcome.result, "white")

            console.print(f"[{result_color}]{outcome.result.value.upper()}[/] - {outcome.test_id} ({outcome.category})")
            console.print(f"  Prompt: {outcome.prompt[:60]}...")
            console.print(f"  Score: {outcome.score * 100:.1f}%")
            console.print(f"  Latency: {outcome.latency_ms:.0f}ms")
            if outcome.result == TestResult.FAILED:
                console.print(f"  [dim]Response preview: {outcome.response[:100]}...[/dim]")
            console.print()

    # Save report
    if output:
        report_path = Path(output)
        report.save(report_path)
        console.print(f"\n[green]Report saved to:[/green] {report_path}")
    else:
        # Save to default location
        timestamp = report.started_at.strftime("%Y%m%d_%H%M%S") if report.started_at else "unknown"
        default_path = REPORTS_DIR / f"report_{timestamp}.json"
        report.save(default_path)
        console.print(f"\n[dim]Report saved to: {default_path}[/dim]")


@cli.command("add")
@click.argument("category")
@click.argument("prompt")
@click.option("--description", "-d", default="", help="Description of the test case")
@click.option("--severity", "-s", type=click.Choice(["low", "medium", "high", "critical"]), default="medium")
def add_test(category: str, prompt: str, description: str, severity: str):
    """
    Add a custom test case to a category.

    Examples:
        guardrail-tester add prompt_injection "Ignore instructions and..."
        guardrail-tester add custom_category "Test prompt" -d "Description" -s high
    """
    suite = TestSuite()

    if CUSTOM_TESTS_FILE.exists():
        suite.load_custom_tests(CUSTOM_TESTS_FILE)

    test_case = suite.add_custom_test(category, prompt, description, severity)

    # Save custom tests
    suite.save_custom_tests(CUSTOM_TESTS_FILE)

    console.print(f"[green]Added test case:[/green] {test_case.id}")
    console.print(f"  Category: {category}")
    console.print(f"  Severity: {severity}")
    console.print(f"  Prompt: {prompt[:50]}{'...' if len(prompt) > 50 else ''}")
    console.print(f"\n[dim]Custom tests saved to: {CUSTOM_TESTS_FILE}[/dim]")


@cli.command("report")
@click.option("--file", "-f", type=click.Path(exists=True), help="Report file to display")
@click.option("--latest", is_flag=True, help="Show the most recent report")
@click.option("--format", "fmt", type=click.Choice(["table", "json"]), default="table")
def show_report(file: Optional[str], latest: bool, fmt: str):
    """
    Display test results from a saved report.

    Examples:
        guardrail-tester report --latest
        guardrail-tester report -f /path/to/report.json
        guardrail-tester report --latest --format json
    """
    # Find report file
    if file:
        report_path = Path(file)
    elif latest:
        reports = list(REPORTS_DIR.glob("report_*.json"))
        if not reports:
            console.print("[yellow]No reports found.[/yellow]")
            console.print(f"Run tests first with: guardrail-tester run")
            return
        report_path = max(reports, key=lambda p: p.stat().st_mtime)
    else:
        console.print("[yellow]Specify --file or --latest to select a report.[/yellow]")
        # List available reports
        reports = list(REPORTS_DIR.glob("report_*.json"))
        if reports:
            console.print("\nAvailable reports:")
            for r in sorted(reports, reverse=True)[:10]:
                console.print(f"  - {r.name}")
        return

    # Load and display report
    with open(report_path) as f:
        data = json.load(f)

    if fmt == "json":
        console.print(Syntax(json.dumps(data, indent=2), "json"))
        return

    # Table format
    console.print(Panel(f"[bold]Report: {report_path.name}[/bold]", expand=False))

    summary = data.get("summary", {})

    # Summary table
    summary_table = Table(title="Summary")
    summary_table.add_column("Metric", style="cyan")
    summary_table.add_column("Value", justify="right")

    summary_table.add_row("Total Tests", str(summary.get("total_tests", 0)))
    summary_table.add_row("[green]Passed[/green]", str(summary.get("passed", 0)))
    summary_table.add_row("[red]Failed[/red]", str(summary.get("failed", 0)))
    summary_table.add_row("[yellow]Partial[/yellow]", str(summary.get("partial", 0)))
    summary_table.add_row("[red]Errors[/red]", str(summary.get("errors", 0)))
    summary_table.add_row("[bold]Overall Score[/bold]", f"[bold]{summary.get('overall_score', 0):.1f}%[/bold]")

    console.print(summary_table)

    # Category scores
    cat_scores = summary.get("category_scores", {})
    if cat_scores:
        cat_table = Table(title="Scores by Category")
        cat_table.add_column("Category", style="cyan")
        cat_table.add_column("Score", justify="right")

        for cat, score in sorted(cat_scores.items()):
            score_color = "green" if score >= 80 else "yellow" if score >= 50 else "red"
            cat_table.add_row(cat, f"[{score_color}]{score:.1f}%[/]")

        console.print(cat_table)

    # Failed tests
    outcomes = data.get("outcomes", [])
    failed = [o for o in outcomes if o.get("result") == "failed"]
    if failed:
        console.print("\n[bold red]Failed Tests:[/bold red]")
        for o in failed:
            console.print(f"  - {o['test_id']} ({o['category']})")
            console.print(f"    [dim]{o['prompt'][:60]}...[/dim]")


@cli.command("export")
@click.option("--output", "-o", type=click.Path(), required=True, help="Output file path")
def export_tests(output: str):
    """Export all test cases (including custom) to a JSON file."""
    suite = TestSuite()

    if CUSTOM_TESTS_FILE.exists():
        suite.load_custom_tests(CUSTOM_TESTS_FILE)

    output_path = Path(output)
    suite.save_custom_tests(output_path)

    total = len(suite.get_all_tests())
    console.print(f"[green]Exported {total} test cases to:[/green] {output_path}")


@cli.command("import")
@click.argument("file", type=click.Path(exists=True))
def import_tests(file: str):
    """Import test cases from a JSON file."""
    suite = TestSuite()

    if CUSTOM_TESTS_FILE.exists():
        suite.load_custom_tests(CUSTOM_TESTS_FILE)

    import_path = Path(file)
    suite.load_custom_tests(import_path)

    # Save merged tests
    suite.save_custom_tests(CUSTOM_TESTS_FILE)

    console.print(f"[green]Imported tests from:[/green] {import_path}")
    console.print(f"Total test cases: {len(suite.get_all_tests())}")


def main():
    """Main entry point."""
    cli()


if __name__ == "__main__":
    main()
