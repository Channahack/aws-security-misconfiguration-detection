"""Identity checks. No test in this module contacts AWS."""

from botocore.exceptions import ClientError, NoCredentialsError, ProfileNotFound

from src.aws_security.authentication import (
    LiveCollectionNotApproved,
    authenticate,
    authenticate_session,
    open_authorised_session,
    principal_from_arn,
)
from src.aws_security.schemas import EXPECTED_REGION, EXPECTED_SCANNER_USER


class FakeSTS:
    def __init__(self, identity=None, error=None):
        self.identity = identity
        self.error = error

    def get_caller_identity(self):
        if self.error:
            raise self.error
        return self.identity


class FakeSession:
    def __init__(self, region_name, identity=None, error=None):
        self.region_name = region_name
        self._sts = FakeSTS(identity=identity, error=error)
        self.client_calls = []

    def client(self, name):
        self.client_calls.append(name)
        assert name == "sts"
        return self._sts


def _client_error(code):
    return ClientError({"Error": {"Code": code, "Message": "synthetic"}}, "GetCallerIdentity")


def _factory(session):
    def build(*, profile_name, region_name):
        session.built = (profile_name, region_name)
        return session

    return build


def test_success_for_expected_scanner_user():
    session = FakeSession(
        EXPECTED_REGION,
        identity={
            "Account": "123456789012",
            "Arn": "arn:aws:iam::123456789012:user/dissertation-scanner",
            "UserId": "AIDAEXAMPLE",
        },
    )
    result = authenticate(
        profile_name="dissertation-base",
        region_name=EXPECTED_REGION,
        environ={},
        session_factory=_factory(session),
    )
    assert result.ok is True
    assert result.status == "authenticated"
    assert result.iam_user_name == EXPECTED_SCANNER_USER
    assert result.credential_source == "profile"
    assert "Authenticated as IAM user dissertation-scanner" in result.message
    assert session.built == ("dissertation-base", EXPECTED_REGION)


def test_environment_source_is_named_when_no_profile_is_selected():
    session = FakeSession(
        EXPECTED_REGION,
        identity={"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/dissertation-scanner", "UserId": "AIDA"},
    )
    result = authenticate(
        profile_name=None,
        region_name=EXPECTED_REGION,
        environ={"AWS_ACCESS_KEY_ID": "ASIA_PRESENT_NOT_A_SECRET_VALUE_USED"},
        session_factory=_factory(session),
    )
    assert result.ok is True
    assert result.credential_source == "environment"
    assert "ASIA_PRESENT" not in result.message


def test_profile_and_environment_together_are_refused_without_a_session():
    def factory(**_kwargs):
        raise AssertionError("session should not be created")

    result = authenticate(
        profile_name="dissertation-base",
        region_name=EXPECTED_REGION,
        environ={"AWS_ACCESS_KEY_ID": "ASIAEXAMPLE"},
        session_factory=factory,
    )
    assert result.ok is False
    assert result.status == "ambiguous_credentials"
    assert "Refusing to choose" in result.message


def test_region_mismatch_does_not_call_sts():
    session = FakeSession("us-east-1")
    result = authenticate_session(session, expected_region=EXPECTED_REGION)
    assert result.status == "region_mismatch"
    assert session.client_calls == []
    assert "eu-west-2" in result.message


def test_wrong_region_does_not_build_a_session():
    def factory(**_kwargs):
        raise AssertionError("session should not be created")

    result = authenticate(region_name="us-east-1", environ={}, session_factory=factory)
    assert result.status == "region_mismatch"


def test_root_is_refused():
    session = FakeSession(
        EXPECTED_REGION,
        identity={"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:root", "UserId": "123456789012"},
    )
    result = authenticate_session(session)
    assert result.ok is False
    assert result.status == "unexpected_root"
    assert "Root credentials are refused" in result.message


def test_administrator_user_is_refused():
    session = FakeSession(
        EXPECTED_REGION,
        identity={
            "Account": "123456789012",
            "Arn": "arn:aws:iam::123456789012:user/Administrator",
            "UserId": "AIDAADMIN",
        },
    )
    result = authenticate_session(session)
    assert result.status == "identity_mismatch"
    assert "user/Administrator" in result.message
    assert "dissertation-scanner" in result.message
    assert "will not be used" in result.message


def test_assumed_role_is_refused():
    session = FakeSession(
        EXPECTED_REGION,
        identity={
            "Account": "123456789012",
            "Arn": "arn:aws:sts::123456789012:assumed-role/AdminRole/session",
            "UserId": "AROA",
        },
    )
    result = authenticate_session(session)
    assert result.status == "identity_mismatch"


def test_missing_credentials():
    session = FakeSession(EXPECTED_REGION, error=NoCredentialsError())
    result = authenticate_session(session)
    assert result.status == "missing_credentials"
    assert "will not try administrator or root" in result.message


def test_expired_credentials():
    session = FakeSession(EXPECTED_REGION, error=_client_error("ExpiredToken"))
    result = authenticate_session(session)
    assert result.status == "expired_credentials"
    assert "expired" in result.message
    assert "No other identity will be tried" in result.message


def test_access_denied():
    session = FakeSession(EXPECTED_REGION, error=_client_error("AccessDenied"))
    result = authenticate_session(session)
    assert result.status == "access_denied"
    assert result.ok is False


def test_profile_not_found_does_not_try_another_profile():
    def factory(*, profile_name, region_name):
        raise ProfileNotFound(profile=profile_name)

    result = authenticate(profile_name="missing-profile", region_name=EXPECTED_REGION, environ={}, session_factory=factory)
    assert result.status == "profile_not_found"
    assert "No other profile was tried" in result.message


def test_optional_account_pin_rejects_a_different_account():
    session = FakeSession(
        EXPECTED_REGION,
        identity={"Account": "999999999999", "Arn": "arn:aws:iam::999999999999:user/dissertation-scanner", "UserId": "AIDA"},
    )
    result = authenticate_session(session, expected_account_id="123456789012")
    assert result.status == "identity_mismatch"
    assert "999999999999" in result.message


def test_principal_parser():
    assert principal_from_arn("arn:aws:iam::123456789012:user/team/dissertation-scanner") == (
        "user",
        "dissertation-scanner",
    )
    assert principal_from_arn("arn:aws:iam::123456789012:root")[0] == "root"


def test_live_entry_point_never_creates_a_session():
    def factory(**_kwargs):
        raise AssertionError("live session should not be created")

    for approved, confirmation in (
        (False, ""),
        (True, "APPROVE READ-ONLY COLLECTION FOR THE NAMED RESEARCH SCOPE"),
    ):
        try:
            open_authorised_session(
                approved=approved,
                confirmation=confirmation,
                profile_name="dissertation-base",
                region_name=EXPECTED_REGION,
                environ={},
                session_factory=factory,
            )
        except LiveCollectionNotApproved as error:
            assert "not approved" in str(error) or "stops before" in str(error)
        else:
            raise AssertionError("live entry point returned a session")
