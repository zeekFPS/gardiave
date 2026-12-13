"""Gateway de notification : un contrat unique, plusieurs canaux interchangeables.

Principe : le pipeline produit des `AlertGroup` (une techno, une vague de CVEs),
le gateway les livre aux canaux actifs et renvoie un recu par canal. Un canal qui
echoue ne bloque jamais les autres, et l'echec est remonte (jamais avale).

Contrat :
    class Notifier(Protocol):
        name: str
        def available(self) -> bool: ...
        def send(self, groups: list[AlertGroup]) -> Receipt: ...

Canaux cables : teams (Adaptive Card via Workflows), mail (SMTP), dryrun (log).
Stubs declares mais non implementes : slack, discord (voir `STUBS`).
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field

from .. import config

log = logging.getLogger(__name__)


@dataclass
class AlertGroup:
    """Une techno touchee, avec sa vague de CVE du jour.

    Un seul message par (techno, jour) : c est la regle anti-bruit du message.
    """

    techno: str
    priority: str
    window_date: str
    cves: list[dict] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.cves)

    @property
    def max_cvss(self) -> float | None:
        scores = [c["cvss"] for c in self.cves if c.get("cvss") is not None]
        return max(scores) if scores else None

    @property
    def headline(self) -> str:
        n = self.count
        label = "faille critique" if n == 1 else "failles critiques"
        return "%s : %d %s" % (self.techno.upper(), n, label)

    def fixes(self) -> list[str]:
        """Versions de correctif citees dans les enregistrements (best effort)."""
        out = []
        for cve in self.cves:
            for fix in (cve.get("fixed_versions") or []):
                if fix not in out:
                    out.append(fix)
        return out

    def to_dict(self) -> dict:
        return {"techno": self.techno, "priority": self.priority, "date": self.window_date,
                "count": self.count, "max_cvss": self.max_cvss, "headline": self.headline,
                "cves": self.cves}


@dataclass
class Receipt:
    channel: str
    ok: bool
    detail: str = ""
    status_code: int | None = None

    def to_dict(self) -> dict:
        return {"channel": self.channel, "ok": self.ok, "detail": self.detail,
                "status_code": self.status_code}


class Notifier:
    name = "abstract"

    def available(self) -> bool:
        raise NotImplementedError

    def send(self, groups: list[AlertGroup]) -> Receipt:
        raise NotImplementedError


class DryRunNotifier(Notifier):
    """Canal par defaut : trace ce qui aurait ete envoye, ne sort jamais rien."""

    name = "dryrun"

    def available(self) -> bool:
        return True

    def send(self, groups: list[AlertGroup]) -> Receipt:
        for group in groups:
            log.info("[dryrun] %s | %s | %s", group.priority, group.headline,
                     ", ".join(c["id"] for c in group.cves))
        return Receipt(self.name, True, "tracé dans les logs (%d groupe(s))" % len(groups))


def build_gateway(channels: list[str] | None = None) -> "Gateway":
    """Construit le gateway depuis NOTIFY_CHANNELS (defaut : dryrun)."""
    from .mail import MailNotifier
    from .teams import TeamsNotifier

    registry = {
        "teams": TeamsNotifier,
        "mail": MailNotifier,
        "dryrun": DryRunNotifier,
    }
    names = channels if channels is not None else [
        n.strip().lower() for n in (config.NOTIFY_CHANNELS or "dryrun").split(",") if n.strip()]
    notifiers: list[Notifier] = []
    for name in names:
        if name in STUBS:
            log.warning("canal %s declare mais non implemente (stub), ignore", name)
            continue
        factory = registry.get(name)
        if factory is None:
            log.warning("canal inconnu ignore : %s", name)
            continue
        instance = factory()
        if not instance.available():
            log.warning("canal %s configuré mais indisponible (variable manquante), ignore", name)
            continue
        notifiers.append(instance)
    if not notifiers:
        notifiers = [DryRunNotifier()]
    return Gateway(notifiers)


class Gateway:
    def __init__(self, notifiers: list[Notifier]):
        self.notifiers = notifiers

    def channels(self) -> list[dict]:
        return [{"name": n.name, "available": n.available()} for n in self.notifiers]

    def send(self, groups: list[AlertGroup]) -> list[Receipt]:
        """Livre a tous les canaux. Un echec n empeche pas les suivants."""
        if not groups:
            return []
        receipts = []
        for notifier in self.notifiers:
            try:
                receipts.append(notifier.send(groups))
            except Exception as exc:  # noqa: BLE001
                log.exception("canal %s en echec", notifier.name)
                receipts.append(Receipt(notifier.name, False, "exception : %r" % (exc,)))
        return receipts


# Canaux prevus dans le contrat, pas encore implementes.
STUBS = {"slack", "discord"}
