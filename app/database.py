from sqlalchemy import create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker

# This is the connection string. For SQLite, it's just a file path.
# The file `taskmanager.db` will be created in the project root when the app starts.
DATABASE_URL = "sqlite:///./taskmanager.db"

# The engine is the core interface to the database.
# `connect_args` is SQLite-specific — it allows the same connection to be used
# across multiple threads (FastAPI can handle requests concurrently).
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
)

# Each instance of SessionLocal is a database session (a single "conversation" with the DB).
# autocommit=False means we control when changes are committed.
# autoflush=False means SQLAlchemy won't automatically push pending changes to the DB
# before every query — we control that too.
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

# Base is the class our models will inherit from.
# SQLAlchemy uses it to track all the models (tables) we define.
Base = declarative_base()


# This is a FastAPI dependency — it yields a DB session for each request,
# then closes it when the request is done (the `finally` block always runs).
# Routes will declare `db: Session = Depends(get_db)` to receive this.
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
