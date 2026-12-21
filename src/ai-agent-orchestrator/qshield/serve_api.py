"""Start the HTTP API with restrictive default permissions for evidence files."""

import os

import uvicorn


def main() -> None:
    os.umask(0o077)
    uvicorn.run(
        "qshield.api:app",
        host="0.0.0.0",
        port=8080,
        access_log=False,
    )


if __name__ == "__main__":
    main()
