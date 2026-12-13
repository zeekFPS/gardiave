"""Prechauffe le cache des familles au demarrage du serveur."""
import logging

log = logging.getLogger("gardiave.prewarm")

def prewarm():
    from . import db
    from .api import _family_payload
    try:
        con = db.connect()
        try:
            payload = _family_payload(con)
            log.info("cache familles pret : %s familles", len(payload["buckets"]))
        finally:
            con.close()
    except Exception:  # noqa: BLE001
        log.exception("prechauffage du cache familles en echec")
