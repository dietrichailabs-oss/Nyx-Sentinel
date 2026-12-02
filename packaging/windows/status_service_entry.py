"""Production Windows status-only executable entry; not an enforcement helper."""
from nyx_sentinel.windows_status_service import main

if __name__ == '__main__':
    raise SystemExit(main(production=True))
