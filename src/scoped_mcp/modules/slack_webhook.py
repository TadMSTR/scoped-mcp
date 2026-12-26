"""Slack webhook module — send messages via an incoming webhook URL.

Write-only. No room/recipient scoping needed — one webhook URL = one channel.
Credential isolation: the agent never sees the webhook URL, error text included
(@audited reduces an httpx error to its method and status).

Required credentials:
    SLACK_WEBHOOK_URL: full Slack incoming webhook URL
"""

from __future__ import annotations

from typing import ClassVar

import httpx

from ._base import ToolModule, tool


def _escape_control(text: str) -> str:
    """Escape &, < and > as Slack's message formatting rules require.

    Slack reads every control sequence (links, @channel/@here/@everyone, user and
    group mentions, dates) from <…>. With those three characters escaped, none can
    be formed, so agent text is shown exactly as written. ``&`` goes first so the
    entities the other two produce are not escaped again.
    """
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class SlackWebhookModule(ToolModule):
    name: ClassVar[str] = "slack_webhook"
    scoping = None
    required_credentials: ClassVar[list[str]] = ["SLACK_WEBHOOK_URL"]

    @tool(mode="write")
    async def send(self, text: str) -> bool:
        """Send a message to the configured Slack channel via webhook.

        Args:
            text: Message text. Slack mrkdwn emphasis (*bold*, _italic_, `code`) works;
                links, mentions (<!channel>, <!here>, <@user>, <!subteam^…>) and other
                <…> control sequences are shown literally and notify no one.

        Returns:
            True on success.
        """
        webhook_url = self.credentials["SLACK_WEBHOOK_URL"]

        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(webhook_url, json={"text": _escape_control(text)})
            response.raise_for_status()

        return True
