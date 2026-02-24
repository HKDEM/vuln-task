import hashlib
from datetime import datetime, timedelta
from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from app import models, schemas
from app.database import get_db

# ⚠️  PHASE 1 VULN 1: Hardcoded secret key in source code.
# If this repo is public (it will be), anyone can forge JWTs.
# Bandit (B105) and CodeQL will both flag this.
# Fix in Phase 2: load from environment variable.
SECRET_KEY = "supersecretkey123"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# This tells FastAPI where clients should send their token.
# `/users/login` is the URL that issues tokens.
# FastAPI uses this to generate the "Authorize" button in the auto-generated docs.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/users/login")


# ⚠️  PHASE 1 VULN 2: MD5 used for password hashing.
# MD5 is a fast hashing algorithm — that's exactly the problem.
# Fast = easy to brute force. It's also not salted here.
# Bandit (B324) will flag `hashlib.md5`.
# Fix in Phase 2: use passlib with bcrypt.
def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return hash_password(plain_password) == hashed_password


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()

    # Set token expiry. If no delta passed, default to 15 minutes.
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=15))
    to_encode.update({"exp": expire})

    # Sign the token with our secret key using the HS256 algorithm.
    # The resulting string is what we return to the client.
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
) -> models.User:
    """
    This is a FastAPI dependency that protects routes.
    Any route that declares `current_user = Depends(get_current_user)`
    will automatically:
      1. Extract the Bearer token from the Authorization header
      2. Decode and validate it
      3. Look up the user in the DB
      4. Return the User object — or raise 401 if anything fails
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
        token_data = schemas.TokenData(username=username)
    except JWTError:
        raise credentials_exception

    user = db.query(models.User).filter(
        models.User.username == token_data.username
    ).first()

    if user is None:
        raise credentials_exception

    return user
