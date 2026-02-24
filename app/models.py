from sqlalchemy import Boolean, Column, ForeignKey, Integer, String, DateTime
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.database import Base


class User(Base):
    # `__tablename__` tells SQLAlchemy what to call this table in the database.
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)

    # ⚠️  PHASE 1 VULN: We'll store a weak hash here (MD5) instead of bcrypt.
    # The column is named `hashed_password` to look legitimate — but the auth
    # layer will be doing the wrong thing. Bandit will catch this.
    hashed_password = Column(String, nullable=False)

    # This sets up a Python-level relationship — it doesn't create a column.
    # `tasks` will be a list of Task objects belonging to this user.
    # `back_populates` links it to the `owner` attribute on Task.
    tasks = relationship("Task", back_populates="owner")


class Task(Base):
    __tablename__ = "tasks"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    description = Column(String, nullable=True)
    completed = Column(Boolean, default=False)

    # `func.now()` sets the default to the current timestamp at insert time.
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    # This IS a real column — a foreign key pointing to users.id.
    # This is what ties every task to a specific user.
    # ⚠️  PHASE 1 VULN: The routes won't always check this matches the logged-in user.
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=False)

    # Python-level back-reference — task.owner gives you the User object.
    owner = relationship("User", back_populates="tasks")
