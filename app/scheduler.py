"""Cron interne : frequence configurable en base, rien la nuit ni le week-end.

La frequence vient de la table `settings` (modifiable depuis l'UI) et non plus
d'une variable d'environnement seules, donc changer le rythme ne demande pas de
redemarrer le conteneur : `reschedule()` reprend le job a la volee.

La liste surveillee vient de la table `inventory`, avec `WATCH_TECHNOS` en
repli pour un deploiement sans UI.
"""
import logging
from datetime import datetime
from zoneinfo import ZoneInfo

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from . import channels, config, db, pipeline

log = logging.getLogger("gardiave.scheduler")

_SCHEDULER: BackgroundScheduler | None = None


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


def business_hours_now() -> bool:
    """Vrai en semaine entre 8h et 20h, heure de Paris.

    Un intervalle de 1 minute doit rester muet la nuit : sinon il reveille la
    boite mail de tout le monde a 3h du matin, ce qui est exactement le bruit
    que l'outil doit eviter.
    """
    now = datetime.now(ZoneInfo(config.SCHEDULE_TZ))
    if now.weekday() >= 5:
        return False
    start, _, end = config.SCHEDULE_HOURS.partition("-")
    return int(start) <= now.hour <= int(end)


def _job():
    if not business_hours_now():
        return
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


def build_trigger(schedule_key: str):
    """Traduit une cle de frequence (`1m`, `15m`, `1h`, `1d`, `1w`) en trigger.

    Sous l'heure : intervalle fixe (le filtre horaire est dans le job).
    Au-dela : cron, une execution par jour a l'ouverture de la plage.
    """
    minutes = channels.SCHEDULE_MINUTES.get(schedule_key, 60)
    tz = ZoneInfo(config.SCHEDULE_TZ)
    if minutes < 60:
        return IntervalTrigger(minutes=minutes, timezone=tz)
    if minutes < 1440:
        return CronTrigger(day_of_week=config.SCHEDULE_DAYS, hour=config.SCHEDULE_HOURS,
                           minute="0", timezone=tz)
    if minutes < 10080:
        return CronTrigger(hour=8, minute="0", timezone=tz)
    return CronTrigger(day_of_week="mon", hour=8, minute="0", timezone=tz)


def build_scheduler(schedule_key: str | None = None) -> BackgroundScheduler:
    global _SCHEDULER
    if schedule_key is None:
        con = db.connect()
        try:
            schedule_key = channels.get_schedule(con)
        finally:
            con.close()
    scheduler = BackgroundScheduler(timezone=ZoneInfo(config.SCHEDULE_TZ))
    scheduler.add_job(_job, build_trigger(schedule_key), id="collecte",
                      replace_existing=True, max_instances=1, coalesce=True)
    _SCHEDULER = scheduler
    return scheduler


def reschedule(schedule_key: str) -> bool:
    """Change la frequence a chaud. False si aucun scheduler ne tourne."""
    if _SCHEDULER is None:
        return False
    _SCHEDULER.reschedule_job("collecte", trigger=build_trigger(schedule_key))
    log.info("frequence du cycle : %s", schedule_key)
    return True
