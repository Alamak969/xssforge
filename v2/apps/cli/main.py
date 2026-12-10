import typer

app = typer.Typer(
    name="xssforge-v2",
    help="XSSForge V2 — authorized security assessment platform.",
    no_args_is_help=True,
)


@app.command()
def version() -> None:
    """Show the V2 foundation version."""
    typer.echo("XSSForge V2 2.0.0a0 (foundation scaffold; scanning not yet enabled)")


if __name__ == "__main__":
    app()