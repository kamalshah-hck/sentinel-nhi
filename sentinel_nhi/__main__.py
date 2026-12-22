"""Launcher: ``python -m sentinel_nhi [--host 127.0.0.1] [--port 8791]``.

Serves the local dashboard only; it never calls AWS. Create the first
Administrator first with ``python -m sentinel_nhi.access`` once a data
directory (SENTINEL_NHI_DATA, default ``<project>/data``) holds
``inventory.json``.
"""

import argparse


def main():
    parser = argparse.ArgumentParser(description="Run the local Sentinel-NHI dashboard.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8791)
    args = parser.parse_args()
    import uvicorn

    uvicorn.run("sentinel_nhi.main:app", host=args.host, port=args.port)


if __name__ == "__main__":
    main()
