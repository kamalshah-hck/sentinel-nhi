"""Compatibility shim: lab tooling moved to sentinel_nhi.lab.check_shared_lambda_role.

The read-only product path does not use this module. Running it as a
script still requires the live-AWS confirmation guard in
sentinel_nhi.lab.
"""

from sentinel_nhi.lab.check_shared_lambda_role import *  # noqa: F401,F403
from sentinel_nhi.lab.check_shared_lambda_role import __dict__ as _lab_dict

globals().update({key: value for key, value in _lab_dict.items()
                   if not key.startswith("__")})

if __name__ == "__main__":
    main()  # noqa: F405
