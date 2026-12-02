"""Non-distributable native SCM fixture; exercises the shared status-only worker."""
from nyx_sentinel.windows_status_service import main


if __name__ == '__main__':
    raise SystemExit(main(production=False))
