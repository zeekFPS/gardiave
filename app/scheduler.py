"""Cron interne APScheduler : 8h-20h Europe/Paris, du lundi au vendredi, rien la nuit.

La liste surveillee vient de la table `inventory` (page de coche), avec
`WATCH_TECHNOS` en repli pour un deploiement sans UI.
"""
import logging
from zoneinfo import ZoneInfo

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

from . import config, db, pipeline

log = logging.getLogger("gardiave.scheduler")


def watch_list(con=None):
    """Inventaire en base d'abord, WATCH_TECHNOS en repli."""
    own = con is None
    con = con or db.connect()
    try:
        rows = con.execute("SELECT techno FROM inventory ORDER BY techno").fetchall()
        stored = [row["techno"] for row in rows]
    except Exception:  # noqa: BLE001 - base pas encore initialisee
        stored = []
    finally:
        if own:
            con.close()
    if stored:
        return stored
    return [item.strip() for item in config.WATCH_TECHNOS.split(",") if item.strip()]


def _job():
    con = db.connect()
    try:
        technos = watch_list(con)
        if not technos:
            log.warning("aucune techno surveillee (inventaire vide et WATCH_TECHNOS vide)")
            return
        # On rafraichit les flux a chaque cycle : sinon le cron relit une base
        # figee depuis l'installation et ne voit aucune CVE nouvelle.
        _, stats = pipeline.run_cycle(con, technos, dry_run=config.DRY_RUN,
                                      refresh_sources=config.REFRESH_SOURCES)
        log.info("cycle termine : %s", stats)
    except Exception:  # noqa: BLE001
        log.exception("cycle en echec")
    finally:
        con.close()


def build_scheduler():
    scheduler = BackgroundScheduler(timezone=ZoneInfo(config.SCHEDULE_TZ))
    trigger = CronTrigger(day_of_week=config.SCHEDULE_DAYS, hour=config.SCHEDULE_HOURS,
                          minute="0", timezone=ZoneInfo(config.SCHEDULE_TZ))
    scheduler.add_job(_job, trigger, id="collecte", replace_existing=True,
                      max_instances=1, coalesce=True)
    return scheduler
