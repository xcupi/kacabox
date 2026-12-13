from datetime import datetime
from pydantic import BaseModel, Field

SOC_EMAIL_PATTERN = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


class LoginRequest(BaseModel):
    email: str = Field(pattern=SOC_EMAIL_PATTERN, max_length=255)
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    email: str


class UserOut(BaseModel):
    id: str
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class UserCreateRequest(BaseModel):
    email: str = Field(pattern=SOC_EMAIL_PATTERN, max_length=255)
    full_name: str = Field(default="SOC Analyst", max_length=120)
    password: str = Field(min_length=8)
    role: str = Field(default="analyst", pattern="^(admin|analyst|readonly)$")


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)


class ApiKeyCreatedResponse(BaseModel):
    id: str
    name: str
    key_prefix: str
    api_key: str  # Shown once upon creation


class ApiKeyOut(BaseModel):
    id: str
    name: str
    key_prefix: str
    is_active: bool
    created_at: datetime
    last_used_at: datetime | None

    model_config = {"from_attributes": True}
