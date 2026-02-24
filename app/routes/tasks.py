from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List

from app import models, schemas, auth
from app.database import get_db

router = APIRouter(prefix="/tasks", tags=["tasks"])


@router.post("/", response_model=schemas.TaskResponse, status_code=201)
def create_task(
    task_data: schemas.TaskCreate,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(auth.get_current_user)
):
    """
    Create a new task. The owner_id is set from the JWT — this one is safe.
    The logged-in user can only create tasks for themselves.
    """
    new_task = models.Task(
        title=task_data.title,
        description=task_data.description,
        owner_id=current_user.id
    )
    db.add(new_task)
    db.commit()
    db.refresh(new_task)
    return new_task


@router.get("/", response_model=List[schemas.TaskResponse])
def list_tasks(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(auth.get_current_user)
):
    """
    List all tasks belonging to the current user. This is safe —
    the WHERE clause filters by owner_id.
    """
    tasks = db.query(models.Task).filter(
        models.Task.owner_id == current_user.id
    ).all()
    return tasks


@router.get("/{task_id}", response_model=schemas.TaskResponse)
def get_task(
    task_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(auth.get_current_user)
):
    """
    ⚠️  PHASE 1 VULN — IDOR:
    We fetch the task by ID but never check if it belongs to the current user.
    User A (token for user id=1) can request GET /tasks/99 and get User B's task
    if they guess or enumerate the task ID.
    This is a logic flaw — no SAST tool will catch this. You have to reason about it.
    """
    task = db.query(models.Task).filter(models.Task.id == task_id).first()

    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    # MISSING: if task.owner_id != current_user.id: raise HTTPException(403)

    return task


@router.put("/{task_id}", response_model=schemas.TaskResponse)
def update_task(
    task_id: int,
    task_data: schemas.TaskUpdate,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(auth.get_current_user)
):
    """
    ⚠️  PHASE 1 VULN — IDOR:
    Same problem as get_task. Any authenticated user can update any task
    by ID — not just their own.
    """
    task = db.query(models.Task).filter(models.Task.id == task_id).first()

    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    # MISSING: ownership check

    # Only update fields that were actually sent (exclude_unset skips fields
    # that weren't included in the request body)
    update_data = task_data.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(task, field, value)

    db.commit()
    db.refresh(task)
    return task


@router.delete("/{task_id}", status_code=204)
def delete_task(
    task_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(auth.get_current_user)
):
    """
    ⚠️  PHASE 1 VULN — IDOR:
    Any authenticated user can delete any task. No ownership check.
    """
    task = db.query(models.Task).filter(models.Task.id == task_id).first()

    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    # MISSING: ownership check

    db.delete(task)
    db.commit()
