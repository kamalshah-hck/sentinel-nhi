"""Compatibility shim: lab payload moved to sentinel_nhi.lab.lambda_candidate_replay."""

from sentinel_nhi.lab.lambda_candidate_replay import *  # noqa: F401,F403
from sentinel_nhi.lab.lambda_candidate_replay import __dict__ as _lab_dict

globals().update({key: value for key, value in _lab_dict.items()
                   if not key.startswith("__")})
