"""Cron interne APScheduler : 8h-20h Europe/Paris, du lundi au vendredi, rien la nuit."""
import logging
from zoneinfo import ZoneInfo

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger

from . import config, db, pipeline

log = logging.getLogger("cve-watch.scheduler")


def watch_list():
    raw = config.WATCH_TECHNOS
    return [item.strip() for item in raw.split(",") if item.strip()]


def _job():
    con = db.connect()
    try:
        alerts, stats = pipeline.run_cycle(con, watch_list(), dry_run=config.DRY_RUN)
        log.info("cycle termine : %s", stats)
    except Exception:  # noqa: BLE001
        log.exception("cycle en echec")
    finally:
        con.close()


def build_scheduler():
    scheduler = BackgroundScheduler(timezone=ZoneInfo(config.SCHEDULE_TZ))
    if not watch_list():
        log.warning("WATCH_TECHNOS vide : le cron demarre mais ne surveille rien")
    trigger = CronTrigger(day_of_week=config.SCHEDULE_DAYS, hour=config.SCHEDULE_HOURS,
                          minute="0", timezone=ZoneInfo(config.SCHEDULE_TZ))
    scheduler.add_job(_job, trigger, id="collecte", replace_existing=True,
                      max_instances=1, coalesce=True)
    return scheduler
