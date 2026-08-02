from contextlib import asynccontextmanager
from fastapi import FastAPI
from .db import get_db, run_migrations
from .routers import overview, alerts, vulns, feeds, analytics, admin


@asynccontextmanager
async def lifespan(app: FastAPI):
    conn = get_db()
    run_migrations(conn)
    conn.close()
    yield


app = FastAPI(title="CyberVeille Dashboard API", version="1.0", lifespan=lifespan)


@app.get("/health")
def health():
    return {"status": "ok"}


app.include_router(overview.router, prefix="/overview", tags=["Overview"])
app.include_router(alerts.router, prefix="/alerts", tags=["Alerts"])
app.include_router(vulns.router, prefix="/vulns", tags=["Vulnerabilities"])
app.include_router(feeds.router, prefix="/feeds", tags=["Feeds"])
app.include_router(analytics.router, prefix="/analytics", tags=["Analytics"])
app.include_router(admin.router, prefix="/admin", tags=["Admin"])
