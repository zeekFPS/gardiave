"""Canal Slack (Incoming Webhook). Même contrat que Teams, payload Block Kit.

Le webhook Slack s'obtient dans une app Slack : « Incoming Webhooks » > Add New
Webhook > choisir le canal > copier l'URL (`https://hooks.slack.com/services/...`).
"""
from __future__ import annotations

import logging
import time

import httpx

from .. import config
from . import AlertGroup, Notifier, Receipt

log = logging.getLogger(__name__)


def blocks_for(groups: list[AlertGroup]) -> list[dict]:
    """Block Kit : un en-tête, puis un bloc par techno (limite Slack : 50 blocs)."""
    blocks: list[dict] = [
        {"type": "header",
         "text": {"type": "plain_text",
                  "text": "Gardiave — %d groupe(s), %d CVE"
                          % (len(groups), sum(g.count for g in groups))}}
    ]
    emoji = {"P0": ":rotating_light:", "P1": ":warning:", "P2": ":information_source:"}
    for group in groups[:45]:
        text = "%s *%s* — %d CVE" % (emoji.get(group.priority, ""), group.headline, group.count)
        fixes = group.fixes()
        if fixes:
            text += "\nCorrectif : `%s`" % "`, `".join(fixes)
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": text}})
        lines = "\n".join(
            "• `%s` — %s%s" % (cve["id"], cve.get("title") or "",
                               " (CVSS %.1f)" % cve["cvss"] if cve.get("cvss") is not None else "")
            for cve in group.cves[:10])
        if lines:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": lines}})
        blocks.append({"type": "divider"})
    return blocks


class SlackNotifier(Notifier):
    name = "slack"

    def __init__(self, webhook_url: str | None = None):
        self.webhook_url = webhook_url if webhook_url is not None else config.SLACK_WEBHOOK_URL

    def available(self) -> bool:
        return bool(self.webhook_url)

    def send(self, groups: list[AlertGroup]) -> Receipt:
        payload = {"text": "Gardiave : %d groupe(s)" % len(groups), "blocks": blocks_for(groups)}
        last = None
        for attempt in range(3):
            try:
                resp = httpx.post(self.webhook_url, json=payload, timeout=20)
                if resp.status_code == 200:
                    return Receipt(self.name, True, "livré", resp.status_code)
                last = "HTTP %s" % resp.status_code
                if 400 <= resp.status_code < 500 and resp.status_code != 429:
                    return Receipt(self.name, False, last, resp.status_code)
            except Exception as exc:  # noqa: BLE001
                last = repr(exc)
            time.sleep(1.5 * (attempt + 1))
        return Receipt(self.name, False, last or "echec", None)
