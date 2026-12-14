"""Shared API helpers: pagination, safe sorting, CSV export, JSON-safe rows."""
from __future__ import annotations

import csv
import io
from datetime import date, datetime
from decimal import Decimal

from fastapi import HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session


class Page:
    def __init__(self, page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=500)):
        self.page, self.page_size = page, page_size

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size


def paginate(s: Session, q, page: Page, mapper) -> dict:
    total = s.scalar(select(func.count()).select_from(q.order_by(None).subquery()))
    rows = s.execute(q.limit(page.page_size).offset(page.offset)).all()
    return {"items": [mapper(r) for r in rows], "total": total, "page": page.page, "page_size": page.page_size,
            "pages": (total + page.page_size - 1) // page.page_size if total else 0}


def order(q, sort: str | None, allowed: dict, default: str):
    """sort='-risk' style; only whitelisted keys reach SQL."""
    key = sort or default
    desc = key.startswith("-")
    col = allowed.get(key.lstrip("-"))
    if col is None:
        raise HTTPException(400, f"cannot sort by {key!r}; allowed: {', '.join(sorted(allowed))}")
    return q.order_by(col.desc().nulls_last() if desc else col.asc().nulls_last())


def plain(value):
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value


def csv_response(filename: str, header: list[str], rows) -> StreamingResponse:
    def gen():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(header)
        yield "﻿" + buf.getvalue()
        for r in rows:
            buf.seek(0)
            buf.truncate()
            w.writerow([plain(v) if v is not None else "" for v in r])
            yield buf.getvalue()
    return StreamingResponse(gen(), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def bad_request(exc: Exception) -> HTTPException:
    return HTTPException(400, str(exc))
