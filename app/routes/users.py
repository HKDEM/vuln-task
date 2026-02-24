from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app import models, schemas, auth
from app.database import get_db

router = APIRouter(prefix="/users", tags=["users"])


@router.post("/register", response_model=schemas.UserResponse, status_code=201)
def register(user_data: schemas.UserCreate, db: Session = Depends(get_db)):
    """
    Registration endpoint.
    1. Check username isn't already taken
    2. Hash the password (weakly, in Phase 1)
    3. Store the user
    """
    # Check for existing user
    existing = db.query(models.User).filter(
        models.User.username == user_data.username
    ).first()
    if existing:
        raise HTTPException(status_code=400, detail="Username already registered")

    # Hash password and create user object
    hashed = auth.hash_password(user_data.password)
    new_user = models.User(username=user_data.username, hashed_password=hashed)

    db.add(new_user)
    db.commit()
    db.refresh(new_user)  # refresh pulls the generated `id` back from the DB

    return new_user


@router.post("/login", response_model=schemas.Token)
def login(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db)
):
    """
    Login endpoint. Uses OAuth2PasswordRequestForm which expects
    `username` and `password` as form fields (not JSON).
    Returns a JWT on success.

    ⚠️  PHASE 1 VULN: No rate limiting. This endpoint can be brute-forced
    indefinitely. Fix in Phase 2: add slowapi rate limiting middleware.
    """
    user = db.query(models.User).filter(
        models.User.username == form_data.username
    ).first()

    if not user or not auth.verify_password(form_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
        )

    access_token = auth.create_access_token(
        data={"sub": user.username},
        expires_delta=timedelta(minutes=auth.ACCESS_TOKEN_EXPIRE_MINUTES)
    )

    return {"access_token": access_token, "token_type": "bearer"}
