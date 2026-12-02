"""Explicit local Windows status inspection only; no review, cancel or activation."""
from dataclasses import dataclass
import re
from . import winpipe
from .review_wire import AdmissionError, ReviewResult, parse_response, read_frame, write_frame

@dataclass(frozen=True)
class WindowsStatusEndpoint:
    client_sid: str
    digest: str

    def __post_init__(self):
        winpipe.account_sid(self.client_sid)
        if type(self.digest) is not str or re.fullmatch('[a-f0-9]{64}', self.digest) is None:
            raise AdmissionError('independently approved lowercase SHA-256 required')

def current_account_endpoint(digest):
    """Bind the explicit digest to the actual local process token, without IPC."""
    # Validate before invoking native identity lookup; never infer a digest from
    # a service response, an environment variable or an untrusted local file.
    if type(digest) is not str or re.fullmatch('[a-f0-9]{64}', digest) is None:
        raise AdmissionError('independently approved lowercase SHA-256 required')
    return WindowsStatusEndpoint(winpipe._Api().process_sid(), digest)


def inspect_status(endpoint):
    if type(endpoint) is not WindowsStatusEndpoint:
        raise AdmissionError('explicit Windows status endpoint required')
    with winpipe.connect(endpoint.client_sid, timeout=1.5) as stream:
        write_frame(stream, {'op': 'status'})
        response = parse_response(read_frame(stream), digest=endpoint.digest,
                                  expected_state='READY_FOR_REVIEW')
        return ReviewResult(response.state, response.digest, response.prefix_count,
                            response.lease_seconds)
