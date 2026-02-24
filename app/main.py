from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.database import engine, Base
from app.routes import users, tasks

# Create all tables in the database on startup.
# SQLAlchemy looks at all classes that inherit from Base (User, Task)
# and creates their tables if they don't exist yet.
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="Task Manager API",
    description="A deliberately vulnerable task manager for security practice.",
    version="1.0.0"
)

# Register our routers. Each router handles a group of related endpoints.
app.include_router(users.router)
app.include_router(tasks.router)


# ⚠️  PHASE 1 VULN: Global exception handler returns raw error details to the client.
# In production this can leak stack traces, internal paths, library versions, etc.
# Fix in Phase 2: return generic error messages, log details server-side only.
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={
            "error": str(exc),           # leaks internal error message
            "type": type(exc).__name__,  # leaks exception class name
        }
    )


@app.get("/health")
def health_check():
    """Simple health check endpoint — useful for CI and uptime monitoring."""
    return {"status": "ok"}
