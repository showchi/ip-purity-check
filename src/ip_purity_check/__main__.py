"""Allow running via `python3 -m ip_purity_check`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
