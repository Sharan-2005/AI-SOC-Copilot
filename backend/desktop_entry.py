import argparse
import logging
import os
import sys
from pathlib import Path


def _configure_stdio_and_logs():
    """Ensures stdout/stderr are valid streams when packaged with PyInstaller --noconsole."""
    data_dir = os.environ.get("SOC_DATA_DIR") or (
        str(Path(os.environ["APPDATA"]) / "AI SOC Copilot")
        if os.name == "nt" and os.environ.get("APPDATA")
        else str(Path.home() / ".ai-soc-copilot")
    )
    log_dir = Path(data_dir) / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "backend.log"

    if sys.stdout is None:
        sys.stdout = open(log_file, "a", encoding="utf-8", buffering=1)
    if sys.stderr is None:
        sys.stderr = open(log_file, "a", encoding="utf-8", buffering=1)


def main():
    _configure_stdio_and_logs()

    parser = argparse.ArgumentParser(description="AI SOC Copilot Backend Service")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))
    args = parser.parse_args()

    import uvicorn
    from app.main import app

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )

    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        log_level="info",
        use_colors=False,
        access_log=False,
    )


if __name__ == "__main__":
    main()
