"""Private selector 24 adapter for one bounded cleanup ownership Inspect."""

import importlib.util
import os
import re
import sys
from pathlib import Path

DIAGNOSTIC = b"invalid native shm cleanup\n"
INSPECT_PATH = re.compile(
    r"/v(?:1\.41|1\.56)/containers/(?:[0-9a-f]{64}|dl-shm-[A-Za-z0-9]{8}-"
    r"(?:omitted|one_mib|two_mib|one_mib_plus_byte)-(?:oracle|rendered))/json"
)


def load_projector():
    # Isolated Python does not put the script directory on sys.path.
    path = Path(__file__).with_name("native_kernel_cleanup.py")
    spec = importlib.util.spec_from_file_location("shm_cleanup_projector", path)
    if spec is None or spec.loader is None:
        raise ImportError
    projector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(projector)
    return projector


def read_projection(arguments):
    if len(arguments) != 4:
        raise ValueError
    first, first_value, second, second_value = arguments
    if (first, second) == ("--socket", "--path"):
        socket_path, path = first_value, second_value
    elif (first, second) == ("--path", "--socket"):
        path, socket_path = first_value, second_value
    else:
        raise ValueError
    if INSPECT_PATH.fullmatch(path) is None:
        raise ValueError

    projector = load_projector()
    try:
        # Reuse the full response decoder, independent of kernel CLI path admission.
        native = projector.HTTP.request(
            socket_path,
            "GET",
            path,
            timeout=projector.TIMEOUT,
            max_response_bytes=projector.BODY_LIMIT,
            max_request_bytes=projector.REQUEST_LIMIT,
            content_type="application/json",
        )
        if type(native) is not tuple or len(native) != 2:
            raise ValueError
        return projector.encode(projector.project(*native))
    except (projector.ProjectionError, projector.HTTP.TransportError):
        raise ValueError from None


def main(arguments=None):
    try:
        frame = read_projection(sys.argv[1:] if arguments is None else arguments)
        if os.write(1, frame) != len(frame):
            raise OSError
        return 0
    except (ImportError, OSError, ValueError):
        try:
            os.write(2, DIAGNOSTIC)
        except OSError:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
