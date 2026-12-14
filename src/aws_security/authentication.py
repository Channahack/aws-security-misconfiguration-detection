"""STS identity checks for the dedicated read-only scanner.

Credentials are never hard-coded and credential files are never read by
this module. The caller supplies a process environment mapping and, when
a profile is required, an explicit profile name. Boto3's own provider
chain is used only through ``boto3.Session``. If that chain would resolve
to root, or to any principal other than the expected scanner user, the
result is a refusal rather than a scan.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Callable

from src.aws_security.schemas import EXPECTED_REGION, EXPECTED_SCANNER_USER, READ_ONLY_OPERATIONS

SessionFactory = Callable[..., Any]


class LiveCollectionNotApproved(RuntimeError):
    """Raised when a live AWS session is requested without operator approval."""


@dataclass(frozen=True)
class AuthenticationResult:
    ok: bool
    status: str
    message: str
    account_id: str | None = None
    arn: str | None = None
    user_id: str | None = None
    region: str | None = None
    iam_user_name: str | None = None
    credential_source: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "message": self.message,
            "account_id": self.account_id,
            "arn": self.arn,
            "user_id": self.user_id,
            "region": self.region,
            "iam_user_name": self.iam_user_name,
            "credential_source": self.credential_source,
        }


def default_session_factory(*, profile_name: str | None, region_name: str) -> Any:
    """Build a boto3 session. Environment credentials still follow boto3's chain.

    This function is not called unless the operator asks for a session.
    Tests inject their own factory and do not need to reach AWS.
    """
    import boto3

    if profile_name:
        return boto3.Session(profile_name=profile_name, region_name=region_name)
    return boto3.Session(region_name=region_name)


def principal_from_arn(arn: str) -> tuple[str, str | None]:
    """Return ``(kind, iam_user_name)`` for an STS caller ARN."""
    pieces = arn.split(":")
    if len(pieces) < 6:
        return "other", None
    resource = pieces[5]
    if resource == "root":
        return "root", None
    if resource.startswith("user/"):
        return "user", resource.split("/")[-1]
    if resource.startswith("assumed-role/"):
        return "assumed-role", None
    return "other", None


def _profile_not_found_type() -> type[BaseException]:
    try:
        from botocore.exceptions import ProfileNotFound
    except ImportError:  # pragma: no cover - botocore is installed in this project
        return type("ProfileNotFound", (Exception,), {})
    return ProfileNotFound


def authenticate_session(
    session: Any,
    *,
    expected_iam_user_name: str = EXPECTED_SCANNER_USER,
    expected_region: str = EXPECTED_REGION,
    expected_account_id: str | None = None,
    credential_source: str = "supplied_session",
) -> AuthenticationResult:
    """Verify region and STS identity for an already constructed session.

    The STS client is not created when the region is already wrong.
    """
    if not expected_iam_user_name:
        raise ValueError("expected_iam_user_name is required")
    region = getattr(session, "region_name", None)
    if region != expected_region:
        return AuthenticationResult(
            ok=False,
            status="region_mismatch",
            message=(
                f"The session region is {region}. This research scanner expects {expected_region}."
            ),
            region=region,
            credential_source=credential_source,
        )
    if "get_caller_identity" not in READ_ONLY_OPERATIONS:
        raise RuntimeError("STS GetCallerIdentity is not on the read-only allowlist")
    try:
        identity = session.client("sts").get_caller_identity()
    except Exception as error:  # noqa: BLE001 - mapped to a status below
        return _from_sts_exception(error, region=region, credential_source=credential_source)

    arn = identity.get("Arn") if isinstance(identity, Mapping) else None
    account_id = identity.get("Account") if isinstance(identity, Mapping) else None
    user_id = identity.get("UserId") if isinstance(identity, Mapping) else None
    if not arn:
        return AuthenticationResult(
            ok=False,
            status="identity_incomplete",
            message="sts:GetCallerIdentity did not return an ARN. The scanner will not continue.",
            account_id=account_id,
            user_id=user_id,
            region=region,
            credential_source=credential_source,
        )
    kind, user_name = principal_from_arn(str(arn))
    if kind == "root":
        return AuthenticationResult(
            ok=False,
            status="unexpected_root",
            message=(
                f"The caller is the account root ({arn}). Root credentials are refused. "
                f"Authenticate as the dedicated read-only user {expected_iam_user_name}."
            ),
            account_id=account_id,
            arn=str(arn),
            user_id=user_id,
            region=region,
            credential_source=credential_source,
        )
    if kind != "user" or user_name != expected_iam_user_name:
        return AuthenticationResult(
            ok=False,
            status="identity_mismatch",
            message=(
                f"The caller is {arn}. The expected scanner identity is IAM user "
                f"{expected_iam_user_name}. This session will not be used."
            ),
            account_id=account_id,
            arn=str(arn),
            user_id=user_id,
            region=region,
            iam_user_name=user_name,
            credential_source=credential_source,
        )
    if expected_account_id is not None and account_id != expected_account_id:
        return AuthenticationResult(
            ok=False,
            status="identity_mismatch",
            message=(
                f"The caller account is {account_id}. The authorised research account is "
                f"{expected_account_id}. This session will not be used."
            ),
            account_id=account_id,
            arn=str(arn),
            user_id=user_id,
            region=region,
            iam_user_name=user_name,
            credential_source=credential_source,
        )
    return AuthenticationResult(
        ok=True,
        status="authenticated",
        message=(
            f"Authenticated as IAM user {user_name} ({arn}) in {region}. "
            f"Credential source: {credential_source}."
        ),
        account_id=account_id,
        arn=str(arn),
        user_id=user_id,
        region=region,
        iam_user_name=user_name,
        credential_source=credential_source,
    )


def authenticate(
    *,
    profile_name: str | None = None,
    region_name: str = EXPECTED_REGION,
    expected_iam_user_name: str = EXPECTED_SCANNER_USER,
    expected_region: str = EXPECTED_REGION,
    expected_account_id: str | None = None,
    environ: Mapping[str, str] | None = None,
    session_factory: SessionFactory = default_session_factory,
) -> AuthenticationResult:
    """Resolve one credential source and verify the scanner identity.

    An explicit profile and ``AWS_ACCESS_KEY_ID`` together are refused.
    The function does not drop through to another profile, to root, or to
    an administrator user.
    """
    env = os.environ if environ is None else environ
    environment_key = bool(env.get("AWS_ACCESS_KEY_ID"))
    if profile_name and environment_key:
        return AuthenticationResult(
            ok=False,
            status="ambiguous_credentials",
            message=(
                "Both AWS_ACCESS_KEY_ID and an explicit profile name are set. "
                "Refusing to choose between them. Unset the environment credentials "
                "to use the profile, or omit the profile to use the environment credentials."
            ),
            region=region_name,
        )
    if region_name != expected_region:
        return AuthenticationResult(
            ok=False,
            status="region_mismatch",
            message=(
                f"The session region is {region_name}. This research scanner expects {expected_region}."
            ),
            region=region_name,
            credential_source="profile" if profile_name else "environment_or_default_chain",
        )
    try:
        session = session_factory(profile_name=profile_name, region_name=region_name)
    except _profile_not_found_type() as error:
        return AuthenticationResult(
            ok=False,
            status="profile_not_found",
            message=(
                f"AWS profile {profile_name} was not found ({error}). No other profile was tried."
            ),
            region=region_name,
            credential_source="profile",
        )
    except Exception as error:  # noqa: BLE001 - session construction failure is a status
        return AuthenticationResult(
            ok=False,
            status="session_error",
            message=(
                "The AWS session could not be created "
                f"({error.__class__.__name__}). No other identity was tried."
            ),
            region=region_name,
            credential_source="profile" if profile_name else "environment_or_default_chain",
        )
    if profile_name:
        source = "profile"
    elif environment_key:
        source = "environment"
    else:
        source = "default_chain"
    return authenticate_session(
        session,
        expected_iam_user_name=expected_iam_user_name,
        expected_region=expected_region,
        expected_account_id=expected_account_id,
        credential_source=source,
    )


def open_authorised_session(
    *,
    approved: bool,
    confirmation: str,
    profile_name: str | None,
    region_name: str,
    environ: Mapping[str, str] | None = None,
    session_factory: SessionFactory = default_session_factory,
) -> AuthenticationResult:
    """Live entry point. This research phase does not open a real session.

    The approval flag is required so a later experiment cannot call AWS by
    importing the package. This build still refuses after the flag check,
    because live collection has not been approved by the operator.
    """
    if not approved or confirmation != "APPROVE READ-ONLY COLLECTION FOR THE NAMED RESEARCH SCOPE":
        raise LiveCollectionNotApproved(
            "Live AWS collection is not approved for this run. Use local fixtures or stubs."
        )
    raise LiveCollectionNotApproved(
        "Live collection is gated in this implementation phase and stops before "
        "creating an AWS client. Wait for explicit approval of the controlled experiment. "
        f"Profile request: {profile_name or 'environment'}. Region: {region_name}."
    )


def _from_sts_exception(error: Exception, *, region: str, credential_source: str) -> AuthenticationResult:
    name = error.__class__.__name__
    if name in {"NoCredentialsError", "PartialCredentialsError"}:
        return AuthenticationResult(
            ok=False,
            status="missing_credentials",
            message=(
                "No AWS credentials were found in the process environment or the selected profile. "
                "Refresh the MFA session or select the dissertation-base profile explicitly. "
                "The scanner will not try administrator or root credentials."
            ),
            region=region,
            credential_source=credential_source,
        )
    code = ""
    response = getattr(error, "response", None)
    if isinstance(response, Mapping):
        code = str(response.get("Error", {}).get("Code", ""))
    if code in {"ExpiredToken", "ExpiredTokenException", "RequestExpired"}:
        return AuthenticationResult(
            ok=False,
            status="expired_credentials",
            message=(
                "The temporary credentials are expired. Create a new MFA session for the "
                "dissertation-scanner user and run the scanner again. No other identity will be tried."
            ),
            region=region,
            credential_source=credential_source,
        )
    if code in {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "NotAuthorized"}:
        return AuthenticationResult(
            ok=False,
            status="access_denied",
            message=(
                "sts:GetCallerIdentity was denied. The current credentials cannot be used "
                "for this read-only assessment."
            ),
            region=region,
            credential_source=credential_source,
        )
    if code in {"InvalidClientTokenId", "UnrecognizedClientException", "AuthFailure"}:
        return AuthenticationResult(
            ok=False,
            status="rejected_credentials",
            message=(
                "The credentials were rejected by STS. Refresh the MFA session for "
                "dissertation-scanner. No other identity will be tried."
            ),
            region=region,
            credential_source=credential_source,
        )
    return AuthenticationResult(
        ok=False,
        status="api_error",
        message=(
            f"sts:GetCallerIdentity failed ({code or name}). "
            "The failure is not a successful authentication."
        ),
        region=region,
        credential_source=credential_source,
    )
