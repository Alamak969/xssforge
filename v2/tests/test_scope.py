import pytest

from packages.xssforge_security.scope import ScopeError, validate_target


ALLOWED = {"staging.example.com", "*.qa.example.net"}


def test_exact_allowlisted_host() -> None:
    assert validate_target("https://staging.example.com/a", ALLOWED, authorized=True) == "https://staging.example.com/a"


def test_explicit_subdomain_wildcard() -> None:
    validate_target("https://app.qa.example.net", ALLOWED, authorized=True)


@pytest.mark.parametrize("url", [
    "http://localhost/", "http://127.0.0.1/", "http://10.0.0.4/",
    "https://outside.example.org/", "file:///etc/passwd",
    "https://user:pass@staging.example.com/",
])
def test_rejects_unsafe_or_out_of_scope_targets(url: str) -> None:
    with pytest.raises(ScopeError):
        validate_target(url, ALLOWED, authorized=True)


def test_requires_authorization() -> None:
    with pytest.raises(ScopeError, match="authorization"):
        validate_target("https://staging.example.com", ALLOWED, authorized=False)
