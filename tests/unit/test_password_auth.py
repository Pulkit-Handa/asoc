from passlib.hash import bcrypt

from api.routers.auth import _USERS, _authenticate


def test_authenticate_verifies_bcrypt_password(monkeypatch):
    username = "ci-test-user"
    password = "test-password"
    monkeypatch.setitem(_USERS, username, {"password_hash": bcrypt.hash(password)})

    assert _authenticate(username, password)["username"] == username
    assert _authenticate(username, "incorrect-password") is None
