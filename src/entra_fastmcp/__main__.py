"""CLI entrypoint for running the Entra-protected FastMCP server."""

from __future__ import annotations

import uvicorn

from entra_fastmcp.app import create_asgi_app
from entra_fastmcp.config import Settings


def main() -> None:
    """Load settings and start the Uvicorn ASGI server."""
    settings = Settings()  # type: ignore[call-arg]
    app = create_asgi_app(settings=settings)
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
        proxy_headers=True,
    )


if __name__ == "__main__":
    main()
