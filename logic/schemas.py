"""Request payload validation for the JSON API."""

import re
from typing import Annotated

from pydantic import BaseModel, BeforeValidator, ValidationError, model_validator
from pydantic_core import PydanticCustomError

from logic.security import as_text

MAX_PAYLOAD_BYTES = 1_000_000

MISSING_FIELDS_ERROR = "All fields are required."
MISSING_CREDENTIALS_ERROR = "Username and master password are required."
USERNAME_ERROR = (
    "Username must be 3-80 characters and contain only letters, "
    "numbers, '.', '_', '-', '@'."
)
KEY_ERROR = "Invalid cryptographic key or salt format."
INVALID_PAYLOAD_ERROR = "Missing or invalid encrypted data."

USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9_\-\.@]{3,80}$")
HEX_64_REGEX = re.compile(r"^[a-fA-F0-9]{64}$")
IV_B64_REGEX = re.compile(r"^[A-Za-z0-9+/]{16}$")
BASE64_PAYLOAD_REGEX = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

# Coerce any JSON value to a stripped string (non-strings become "")
AsText = Annotated[str, BeforeValidator(as_text)]


def validation_error_message(exc: ValidationError) -> str:
    """Return the first human-readable message from a validation error."""
    errors = exc.errors()
    return errors[0]["msg"] if errors else "Invalid request payload."


class RegisterPayload(BaseModel):

    username: AsText = ""
    auth_key: AsText = ""
    salt: AsText = ""

    @model_validator(mode="after")
    def _check(self) -> "RegisterPayload":
        if not self.username or not self.auth_key or not self.salt:
            raise PydanticCustomError("missing_fields", MISSING_FIELDS_ERROR)
        if not USERNAME_REGEX.fullmatch(self.username):
            raise PydanticCustomError("invalid_username", USERNAME_ERROR)
        if not (
            HEX_64_REGEX.fullmatch(self.auth_key)
            and HEX_64_REGEX.fullmatch(self.salt)
        ):
            raise PydanticCustomError("invalid_key", KEY_ERROR)
        return self


class LoginPayload(BaseModel):

    username: AsText = ""
    auth_key: AsText = ""

    @model_validator(mode="after")
    def _check(self) -> "LoginPayload":
        if not self.username or not self.auth_key:
            raise PydanticCustomError("missing_credentials", MISSING_CREDENTIALS_ERROR)
        return self


class VaultEntryPayload(BaseModel):

    iv: AsText = ""
    encrypted_data: AsText = ""

    @model_validator(mode="after")
    def _check(self) -> "VaultEntryPayload":
        ok = (
            self.iv
            and self.encrypted_data
            and len(self.iv) <= 64
            and len(self.encrypted_data) <= MAX_PAYLOAD_BYTES
            and IV_B64_REGEX.fullmatch(self.iv)
            and BASE64_PAYLOAD_REGEX.fullmatch(self.encrypted_data)
            and len(self.encrypted_data) % 4 == 0
        )
        if not ok:
            raise PydanticCustomError("invalid_payload", INVALID_PAYLOAD_ERROR)
        return self
