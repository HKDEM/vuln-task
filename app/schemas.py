from pydantic import BaseModel
from datetime import datetime
from typing import Optional


# --- User Schemas ---

class UserCreate(BaseModel):
    """What the client sends when registering. We only accept these two fields."""
    username: str
    password: str


class UserResponse(BaseModel):
    """What we send back after creating a user. Notice: no password field.
    We never return the password (even hashed) in a response."""
    id: int
    username: str

    # `model_config` tells Pydantic to read data from SQLAlchemy model attributes
    # (ORM objects), not just plain dicts. Without this, returning a User ORM
    # object from a route would fail.
    model_config = {"from_attributes": True}


# --- Task Schemas ---

class TaskCreate(BaseModel):
    """What the client sends when creating a task."""
    title: str
    description: Optional[str] = None


class TaskUpdate(BaseModel):
    """What the client sends when updating a task.
    All fields are optional — you can update just the title, just completed, etc."""
    title: Optional[str] = None
    description: Optional[str] = None
    completed: Optional[bool] = None


class TaskResponse(BaseModel):
    """What we return when a task is requested."""
    id: int
    title: str
    description: Optional[str]
    completed: bool
    created_at: datetime
    owner_id: int  # ⚠️ Exposing owner_id in the response leaks user enumeration info
                   # — useful for understanding IDOR in Phase 2

    model_config = {"from_attributes": True}


# --- Auth Schemas ---

class Token(BaseModel):
    """The response body when login succeeds."""
    access_token: str
    token_type: str  # will always be "bearer"


class TokenData(BaseModel):
    """Internal schema — what we extract from a decoded JWT payload."""
    username: Optional[str] = None
