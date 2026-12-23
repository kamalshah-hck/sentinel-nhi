"""AWS session construction, including built-in cross-account assume-role.

The audit access model is a client-owned read-only IAM role assumed
with a per-client External ID. ``--assume-role-arn`` (discovery,
activity import, scheduler) makes that a first-class option instead
of requiring an AWS CLI profile that assumes the role externally.

External ID handling, deliberately strict:

* It is read only from the ``SENTINEL_NHI_EXTERNAL_ID`` environment
  variable — never from a CLI argument (shell history / process
  listings), never from a config file, and never stored.
* It is never printed, logged, or written to any status/evidence
  file. ``redact_external_id`` scrubs it from error text before that
  text is surfaced, in case an upstream error ever echoes it.
* When the variable is unset/empty, AssumeRole is called without an
  ExternalId (roles whose trust policy does not require one still
  work; roles that do require one fail closed at AWS).
"""

import os
import re

import boto3
from botocore.config import Config

from sentinel_nhi import paths

EXTERNAL_ID_ENV = "SENTINEL_NHI_EXTERNAL_ID"
ROLE_SESSION_NAME = "sentinel-nhi-audit"
ASSUME_DURATION_SECONDS = 3600
ROLE_ARN = re.compile(
    r"arn:[a-z0-9-]+:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}")


def validate_role_arn(value):
    """Return the stripped role ARN, or raise ValueError (never echoes secrets)."""
    if value is None:
        return None
    arn = str(value).strip()
    if not ROLE_ARN.fullmatch(arn):
        raise ValueError(
            "--assume-role-arn must be an IAM role ARN "
            "(arn:<partition>:iam::<12-digit account>:role/<name>).")
    return arn


def external_id(environ=None):
    """External ID from the environment only; empty means not supplied."""
    env = os.environ if environ is None else environ
    value = env.get(EXTERNAL_ID_ENV, "")
    return value if value else None


def redact_external_id(text, environ=None):
    """Remove the External ID value from text destined for output/logs."""
    secret = external_id(environ)
    if secret and text:
        return str(text).replace(secret, "[external-id-redacted]")
    return text


def mask_role_arn(arn):
    """Role ARN with the account ID masked, safe for status files."""
    if not arn:
        return None
    return re.sub(r"(iam::)[0-9]{8}([0-9]{4}:)", r"\1****\2", arn)


class SessionFactory:
    """Callable ``factory(region) -> boto3.Session``.

    Without a role ARN each call is a plain profile/ambient session.
    With one, the role is assumed once (from the profile/ambient base
    credentials) and the temporary credentials are reused for every
    Region, so a multi-region scan assumes exactly once. Temporary
    credentials live only in memory for this process.
    """

    def __init__(self, profile=None, assume_role_arn=None, *,
                 boto3_module=None, environ=None, config=None):
        self.profile = profile
        self.assume_role_arn = validate_role_arn(assume_role_arn)
        self._boto3 = boto3_module if boto3_module is not None else boto3
        self._environ = environ
        self._config = config or Config(
            retries={"mode": "standard", "total_max_attempts": 3},
            connect_timeout=5, read_timeout=20)
        self._credentials = None

    def _assume(self, region):
        base = self._boto3.Session(
            profile_name=paths.profile(self.profile), region_name=region)
        request = {
            "RoleArn": self.assume_role_arn,
            "RoleSessionName": ROLE_SESSION_NAME,
            "DurationSeconds": ASSUME_DURATION_SECONDS,
        }
        secret = external_id(self._environ)
        if secret is not None:
            request["ExternalId"] = secret
        try:
            response = base.client("sts", config=self._config).assume_role(**request)
        except Exception as exc:
            # Re-raise with any External ID echo scrubbed from the message.
            message = redact_external_id(str(exc), self._environ)
            if message != str(exc):
                raise type(exc)(message) from None
            raise
        credentials = response["Credentials"]
        self._credentials = {
            "aws_access_key_id": credentials["AccessKeyId"],
            "aws_secret_access_key": credentials["SecretAccessKey"],
            "aws_session_token": credentials["SessionToken"],
        }

    def __call__(self, region):
        if self.assume_role_arn is None:
            return self._boto3.Session(
                profile_name=paths.profile(self.profile), region_name=region)
        if self._credentials is None:
            self._assume(region)
        return self._boto3.Session(region_name=region, **self._credentials)


def build_session(profile, region, assume_role_arn=None, **kwargs):
    """One session for ``region`` (see SessionFactory for reuse)."""
    return SessionFactory(profile, assume_role_arn, **kwargs)(region)
