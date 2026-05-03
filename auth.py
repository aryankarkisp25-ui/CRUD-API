"""
🔐 Authentication Utilities
This file contains functions for:
1. Hashing passwords securely
2. Verifying passwords
3. Creating JWT tokens
4. Verifying JWT tokens
"""

from datetime import datetime, timedelta, timezone
from typing import Optional
from passlib.context import CryptContext
from jose import JWTError, jwt

# Configuration
SECRET_KEY = "your-secret-key-change-this-in-production"  # 🚨 Change this in production!
ALGORITHM = "HS256"  # Algorithm for encoding JWT
ACCESS_TOKEN_EXPIRE_MINUTES = 30  # Token valid for 30 minutes

# Password hashing context using bcrypt
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


# ============ PASSWORD FUNCTIONS ============

def hash_password(password: str) -> str:
    """
    Hash a plain text password using bcrypt.
    This is irreversible - you can't get the original password back!
    
    Args:
        password: Plain text password from user
    
    Returns:
        Hashed password string safe to store in database
    """
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify if a plain password matches the hashed password in the database.
    
    Args:
        plain_password: Password entered by user during login
        hashed_password: Hashed password stored in database
    
    Returns:
        True if password is correct, False otherwise
    """
    return pwd_context.verify(plain_password, hashed_password)


# ============ TOKEN FUNCTIONS ============

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """
    Create a JWT token that the user will send with each request.
    
    Args:
        data: Dictionary containing user info (usually {"sub": user_email})
        expires_delta: How long the token is valid (default 30 minutes)
    
    Returns:
        JWT token string
    """
    to_encode = data.copy()
    
    # Set expiration time
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def verify_token(token: str) -> Optional[str]:
    """
    Verify a JWT token and extract the user email from it.
    
    Args:
        token: JWT token from user request
    
    Returns:
        User email if token is valid, None if invalid/expired
    """
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            return None
        return email
    except JWTError:
        return None  # Token is invalid or expired
