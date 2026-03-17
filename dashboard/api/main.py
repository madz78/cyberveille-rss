from fastapi import FastAPI
from .routers import overview, alerts, vulns, feeds, analytics

app = FastAPI(title="CyberVeille Dashboard API", version="1.0")


@app.get("/health")
def health():
    return {"status": "ok"}


app.include_router(overview.router, prefix="/overview", tags=["Overview"])
app.include_router(alerts.router, prefix="/alerts", tags=["Alerts"])
app.include_router(vulns.router, prefix="/vulns", tags=["Vulnerabilities"])
app.include_router(feeds.router, prefix="/feeds", tags=["Feeds"])
app.include_router(analytics.router, prefix="/analytics", tags=["Analytics"])
