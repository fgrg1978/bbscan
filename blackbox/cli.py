"""CLI interface for the black box security scanner."""

import os
import click
from rich.console import Console

os.environ["PATH"] = "/opt/homebrew/bin:" + os.environ.get("PATH", "")

console = Console()


@click.group()
def main():
    """Black Box Security Scanner - AI-powered DAST agent."""
    pass


@main.command()
@click.argument("target")
@click.option("--scope", default="full", type=click.Choice(["full", "recon", "headers", "vulns"]),
              help="Scan scope")
@click.option("--api-key", envvar="ANTHROPIC_API_KEY", help="LLM API key (also reads OPENAI_API_KEY)")
@click.option("--max-turns", default=30, help="Max agent turns")
@click.option("--auth-token", default="", help="Bearer token for authenticated scanning")
@click.option("--auth-cookie", default="", help="Cookie string (e.g. 'session=abc123')")
@click.option("--auth-header", multiple=True, help="Custom auth header (repeatable)")
@click.option("--openapi", default="", help="Direct URL to OpenAPI/Swagger spec")
@click.option("--throttle", default=0, type=int, help="Delay in ms between requests")
@click.option("--report", default="html", type=click.Choice(["html", "json", "both", "none"]),
              help="Report format")
@click.option("--output-dir", default=".", help="Report output directory")
@click.option("--slack-webhook", default="", envvar="BBSCAN_SLACK_WEBHOOK", help="Slack webhook URL")
@click.option("--provider", default="anthropic",
              type=click.Choice(["anthropic", "openai", "ollama", "openai-compatible"]),
              help="LLM provider")
@click.option("--model", default="", help="Model name (e.g. claude-sonnet-4-20250514, gpt-4o, llama3.1:70b)")
@click.option("--llm-base-url", default="", help="Base URL for OpenAI-compatible or Ollama API")
@click.option("--callback", default=0, type=int, help="Start callback server on this port for blind vuln testing")
@click.option("--callback-url", default="", help="External URL for callback server (if behind NAT/tunnel)")
@click.option("--aggressive", is_flag=True, default=False,
              help="Enable aggressive mode: confirm vulns by attempting exploitation (authorized environments only)")
@click.option("--code-path", default="", help="[EXPERIMENTAL] Path to source code for SAST analysis")
def scan(target: str, scope: str, api_key: str, max_turns: int,
         auth_token: str, auth_cookie: str, auth_header: tuple, openapi: str,
         throttle: int, report: str, output_dir: str, slack_webhook: str,
         provider: str, model: str, llm_base_url: str,
         callback: int, callback_url: str, aggressive: bool, code_path: str):
    """Run a security scan against TARGET."""

    # Resolve API key
    if not api_key:
        if provider == "openai":
            api_key = os.environ.get("OPENAI_API_KEY", "")
        elif provider == "ollama":
            api_key = "ollama"  # Ollama doesn't need a key
        elif provider == "openai-compatible":
            api_key = os.environ.get("OPENAI_API_KEY", "") or os.environ.get("LLM_API_KEY", "")

    if not api_key and provider != "ollama":
        console.print(f"[red]Error: Set API key via --api-key or environment variable[/red]")
        raise SystemExit(1)

    if not target.startswith(("http://", "https://")):
        target = f"https://{target}"

    # Build auth config
    auth_config = {"headers": {}, "cookies": {}}
    if auth_token:
        auth_config["headers"]["Authorization"] = f"Bearer {auth_token}"
    if auth_cookie:
        for pair in auth_cookie.split(";"):
            pair = pair.strip()
            if "=" in pair:
                k, v = pair.split("=", 1)
                auth_config["cookies"][k.strip()] = v.strip()
    for header in auth_header:
        if ":" in header:
            k, v = header.split(":", 1)
            auth_config["headers"][k.strip()] = v.strip()

    has_auth = bool(auth_config["headers"] or auth_config["cookies"])
    if has_auth:
        console.print("[green]Auth configured:[/green]")
        if auth_config["headers"]:
            console.print(f"  Headers: {list(auth_config['headers'].keys())}")
        if auth_config["cookies"]:
            console.print(f"  Cookies: {list(auth_config['cookies'].keys())}")

    from .tools import set_auth_config
    set_auth_config(auth_config)

    if aggressive:
        console.print("[bold red]AGGRESSIVE MODE ENABLED[/bold red] - Exploit confirmation tools active")
        console.print("[yellow]Only use in authorized/controlled environments![/yellow]")

    if code_path:
        if not os.path.isdir(code_path):
            console.print(f"[red]Error: --code-path '{code_path}' is not a valid directory[/red]")
            raise SystemExit(1)
        console.print(f"[cyan][EXPERIMENTAL] SAST mode enabled:[/cyan] {os.path.abspath(code_path)}")

    from .agent import run_agent
    run_agent(
        target=target, api_key=api_key, scope=scope, max_turns=max_turns,
        has_auth=has_auth, openapi_url=openapi, throttle_ms=throttle,
        report_format=report, output_dir=output_dir, slack_webhook=slack_webhook,
        provider_name=provider, model=model, base_url=llm_base_url,
        callback_port=callback, callback_url=callback_url,
        aggressive=aggressive, code_path=code_path,
    )


@main.command()
@click.argument("target")
@click.option("--limit", default=10, help="Number of scans to show")
def history(target: str, limit: int):
    """Show scan history for TARGET."""
    from .history import get_scan_history
    if not target.startswith(("http://", "https://")):
        target = f"https://{target}"

    scans = get_scan_history(target, limit)
    if not scans:
        console.print("[yellow]No scan history found.[/yellow]")
        return

    console.print(f"[bold]Scan history for {target}:[/bold]\n")
    for s in scans:
        console.print(f"  {s['timestamp']}  findings: {s['finding_count']}")


@main.command()
def check():
    """Check if required tools are installed."""
    import shutil

    tools = {
        "nuclei": "brew install nuclei",
        "httpx": "brew install httpx",
        "katana": "brew install katana",
        "subfinder": "brew install subfinder",
    }

    sast_tools = {
        "semgrep": "pip install semgrep",
        "bandit": "pip install bandit",
        "gitleaks": "brew install gitleaks",
        "trivy": "brew install trivy",
        "pip-audit": "pip install pip-audit",
    }

    for tool, install_cmd in tools.items():
        if shutil.which(tool):
            console.print(f"  [green]✓[/green] {tool}")
        else:
            console.print(f"  [red]✗[/red] {tool} — install: {install_cmd}")

    console.print("\n  [bold]SAST tools (optional, for --code-path):[/bold]")
    for tool, install_cmd in sast_tools.items():
        if shutil.which(tool):
            console.print(f"  [green]✓[/green] {tool}")
        else:
            console.print(f"  [yellow]![/yellow] {tool} — install: {install_cmd}")

    console.print("\n  [bold]API keys:[/bold]")
    if os.environ.get("ANTHROPIC_API_KEY"):
        console.print(f"  [green]✓[/green] ANTHROPIC_API_KEY")
    else:
        console.print(f"  [yellow]![/yellow] ANTHROPIC_API_KEY not set")

    if os.environ.get("OPENAI_API_KEY"):
        console.print(f"  [green]✓[/green] OPENAI_API_KEY")
    else:
        console.print(f"  [yellow]![/yellow] OPENAI_API_KEY not set")

    # Check Ollama
    if shutil.which("ollama"):
        console.print(f"  [green]✓[/green] ollama")
    else:
        console.print(f"  [yellow]![/yellow] ollama not installed (optional, for local LLM)")


if __name__ == "__main__":
    main()
