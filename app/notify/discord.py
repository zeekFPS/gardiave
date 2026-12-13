"""Canal Discord (webhook de salon). Même contrat, payload en embeds.

Le webhook Discord s'obtient dans les paramètres du salon : « Intégrations » >
« Webhooks » > Nouveau webhook > copier l'URL (`https://discord.com/api/webhooks/...`).
"""
from __future__ import annotations

import logging
import time

import httpx

from .. import config
from . import AlertGroup, Notifier, Receipt

log = logging.getLogger(__name__)

COLOR = {"P0": 0xF85149, "P1": 0xD29922, "P2": 0x58A6FF}


def embeds_for(groups: list[AlertGroup]) -> list[dict]:
    """Un embed par groupe (Discord en accepte 10 par message)."""
    embeds = []
    for group in groups[:10]:
        fixes = group.fixes()
        lines = "\n".join(
            "`%s` %s%s" % (cve["id"], (cve.get("title") or "")[:90],
                           " · CVSS %.1f" % cve["cvss"] if cve.get("cvss") is not None else "")
            for cve in group.cves[:10])
        if group.count > 10:
            lines += "\n… +%d" % (group.count - 10)
        embeds.append({
            "title": "%s %s" % (group.priority, group.headline),
            "description": lines,
            "color": COLOR.get(group.priority, 0x8B949E),
            "footer": {"text": ("Correctif : %s" % ", ".join(fixes)) if fixes else "Gardiave"},
        })
    return embeds


class DiscordNotifier(Notifier):
    name = "discord"

    def __init__(self, webhook_url: str | None = None):
        self.webhook_url = webhook_url if webhook_url is not None else config.DISCORD_WEBHOOK_URL

    def available(self) -> bool:
        return bool(self.webhook_url)

    def send(self, groups: list[AlertGroup]) -> Receipt:
        embeds = embeds_for(groups)
        total = sum(g.count for g in groups)
        payload = {"content": "Gardiave — %d groupe(s), %d CVE" % (len(groups), total),
                   "embeds": embeds}
        last = None
        for attempt in range(3):
            try:
                resp = httpx.post(self.webhook_url, json=payload, timeout=20)
                if resp.status_code in (200, 204):
                    return Receipt(self.name, True, "livré", resp.status_code)
                last = "HTTP %s" % resp.status_code
                if resp.status_code == 429 or resp.status_code >= 500:
                    time.sleep(1.5 * (attempt + 1))
                    continue
                return Receipt(self.name, False, last, resp.status_code)
            except Exception as exc:  # noqa: BLE001
                last = repr(exc)
                time.sleep(1.5 * (attempt + 1))
        return Receipt(self.name, False, last or "echec", None)
