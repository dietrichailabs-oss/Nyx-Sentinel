"""Compatibility entry point; canonical read-only code is in nyx_sentinel."""
from nyx_sentinel.linux_endpoint_review import EndpointReview, CoverageReport, ReviewError, main

if __name__ == "__main__":
    raise SystemExit(main())
