"""Point d entree serveur : API + planificateur APScheduler dans le meme process."""
import logging
import threading
from contextlib import asynccontextmanager

import uvicorn

from . import config, db, scheduler
from .api import app


@asynccontextmanager
async def lifespan(_app):
    con = db.connect()
    db.init_db(con)
    con.close()
    sched = scheduler.build_scheduler()
    sched.start()
    try:
        yield
    finally:
        sched.shutdown(wait=False)


app.router.lifespan_context = lifespan


def run():
    logging.basicConfig(level=config.LOG_LEVEL, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    uvicorn.run(app, host=config.HOST, port=config.PORT, log_level=config.LOG_LEVEL.lower())
