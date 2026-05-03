from pydantic import BaseModel, EmailStr
from typing import Optional

# ============ USER REGISTRATION & RESPONSE ============

class UserCreate(BaseModel):
    """Schema for creating a new user (registration)"""
    name: str
    email: EmailStr
    password: str  # User provides plain password, we'll hash it in the endpoint


class UserResponse(BaseModel):
    """Schema for returning user info (never expose password!)"""
    id: int
    name: str
    email: str

    class Config:
        from_attributes = True


# ============ LOGIN & TOKEN ============

class UserLogin(BaseModel):
    """Schema for login request"""
    email: EmailStr  # User enters email
    password: str    # User enters plain password


class Token(BaseModel):
    """Schema for token response"""
    access_token: str
    token_type: str  # Usually "bearer"


class TokenData(BaseModel):
    """Schema for data extracted from JWT token"""
    email: Optional[str] = None
