"""Secret detection rules.

Patterns are bytes regular expressions. More specific rules come first so a
single span is reported once. Placeholder and redaction markers are filtered
by the scanner, not by these expressions.

Rules that would send an ambiguous value to a provider set ``requires_context``.
Refresh tokens have no verifier.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from re import Pattern
from typing import Literal

Kind = Literal[
    "api_key",
    "oauth_access",
    "refresh_token",
    "pat",
    "bot_token",
    "webhook",
    "private_key",
    "password",
]
Risk = Literal["critical", "high", "medium", "low"]


@dataclass(frozen=True)
class Rule:
    """One detection rule."""

    id: str
    name: str
    provider: str
    regex: Pattern[bytes]
    verifier: str | None
    kind: Kind
    risk: Risk
    rotate_url: str
    requires_context: bool = False
    context_family: str = ""
    value_group: int = 0
    pem_block: bool = False
    skip_reason: str = ""


def _rule(
    rule_id: str,
    name: str,
    provider: str,
    pattern: str,
    verifier: str | None,
    kind: Kind,
    risk: Risk,
    rotate_url: str,
    *,
    requires_context: bool = False,
    context_family: str = "",
    value_group: int = 0,
    pem_block: bool = False,
    skip_reason: str = "",
) -> Rule:
    return Rule(
        id=rule_id,
        name=name,
        provider=provider,
        regex=re.compile(pattern.encode("ascii")),
        verifier=verifier,
        kind=kind,
        risk=risk,
        rotate_url=rotate_url,
        requires_context=requires_context,
        context_family=context_family,
        value_group=value_group,
        pem_block=pem_block,
        skip_reason=skip_reason,
    )


_ANTHROPIC = "https://console.anthropic.com/settings/keys"
_OPENAI = "https://platform.openai.com/api-keys"
_GOOGLE = "https://console.cloud.google.com/apis/credentials"
_GITHUB = "https://github.com/settings/tokens"


def _build() -> tuple[Rule, ...]:
    rules = [
        _rule(
            "anthropic_api",
            "Anthropic API key",
            "Anthropic",
            r"sk-ant-api\d\d-[A-Za-z0-9_\-]{80,}",
            "anthropic_api",
            "api_key",
            "critical",
            _ANTHROPIC,
        ),
        _rule(
            "anthropic_admin",
            "Anthropic admin key",
            "Anthropic",
            r"sk-ant-admin\d\d-[A-Za-z0-9_\-]{60,}",
            "anthropic_admin",
            "api_key",
            "critical",
            _ANTHROPIC,
        ),
        _rule(
            "anthropic_oauth",
            "Anthropic OAuth access token",
            "Anthropic",
            r"sk-ant-oat\d\d-[A-Za-z0-9_\-]{60,}",
            "anthropic_oauth",
            "oauth_access",
            "critical",
            _ANTHROPIC,
        ),
        _rule(
            "anthropic_refresh",
            "Anthropic refresh token",
            "Anthropic",
            r"sk-ant-ort\d\d-[A-Za-z0-9_\-]{60,}",
            None,
            "refresh_token",
            "critical",
            _ANTHROPIC,
            skip_reason="refresh token: not sent",
        ),
        _rule(
            "openai_project",
            "OpenAI project key",
            "OpenAI",
            r"sk-proj-[A-Za-z0-9_\-]{40,}",
            "openai",
            "api_key",
            "critical",
            _OPENAI,
        ),
        _rule(
            "openai_svcacct",
            "OpenAI service account key",
            "OpenAI",
            r"sk-svcacct-[A-Za-z0-9_\-]{40,}",
            "openai",
            "api_key",
            "critical",
            _OPENAI,
        ),
        _rule(
            "openai_admin",
            "OpenAI admin key",
            "OpenAI",
            r"sk-admin-[A-Za-z0-9_\-]{40,}",
            "openai_admin",
            "api_key",
            "critical",
            _OPENAI,
        ),
        _rule(
            "openai_legacy",
            "OpenAI legacy key",
            "OpenAI",
            r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}",
            "openai",
            "api_key",
            "critical",
            _OPENAI,
        ),
        _rule(
            "openrouter",
            "OpenRouter key",
            "OpenRouter",
            r"sk-or-v1-[a-f0-9]{64}",
            "openrouter",
            "api_key",
            "high",
            "https://openrouter.ai/keys",
        ),
        _rule(
            "xai",
            "xAI key",
            "xAI",
            r"xai-[A-Za-z0-9]{70,}",
            "xai",
            "api_key",
            "critical",
            "https://console.x.ai/",
        ),
        _rule(
            "groq",
            "Groq key",
            "Groq",
            r"gsk_[A-Za-z0-9]{50,}",
            "groq",
            "api_key",
            "high",
            "https://console.groq.com/keys",
        ),
        _rule(
            "perplexity",
            "Perplexity key",
            "Perplexity",
            r"pplx-[A-Za-z0-9]{40,}",
            None,
            "api_key",
            "high",
            "https://www.perplexity.ai/settings/api",
            skip_reason="no free read-only endpoint",
        ),
        _rule(
            "mistral",
            "Mistral key",
            "Mistral",
            r"(?i:mistral[_-]?(?:api)?[_-]?key)[\"'\s:=]{1,8}([A-Za-z0-9]{32})",
            "mistral",
            "api_key",
            "high",
            "https://console.mistral.ai/api-keys",
            value_group=1,
        ),
        _rule(
            "google_api",
            "Google API key",
            "Google",
            r"AIza[0-9A-Za-z_\-]{35}",
            "google_api",
            "api_key",
            "medium",
            _GOOGLE,
        ),
        _rule(
            "google_oauth_secret",
            "Google OAuth client secret",
            "Google",
            r"GOCSPX-[A-Za-z0-9_\-]{28}",
            None,
            "password",
            "high",
            _GOOGLE,
            skip_reason="needs the matching client id",
        ),
        _rule(
            "google_refresh",
            "Google OAuth refresh token",
            "Google",
            r"1//0[A-Za-z0-9_\-]{60,}",
            None,
            "refresh_token",
            "critical",
            _GOOGLE,
            skip_reason="refresh token: not sent",
        ),
        _rule(
            "huggingface",
            "Hugging Face token",
            "Hugging Face",
            r"(?<![A-Za-z0-9_/+\-])hf_[A-Za-z0-9]{34}(?![A-Za-z0-9_/+=\-])",
            "huggingface",
            "pat",
            "high",
            "https://huggingface.co/settings/tokens",
        ),
        _rule(
            "replicate",
            "Replicate token",
            "Replicate",
            r"r8_[A-Za-z0-9]{37}",
            "replicate",
            "api_key",
            "high",
            "https://replicate.com/account/api-tokens",
        ),
        _rule(
            "github_classic",
            "GitHub classic PAT",
            "GitHub",
            r"ghp_[A-Za-z0-9]{36}",
            "github",
            "pat",
            "critical",
            _GITHUB,
        ),
        _rule(
            "github_fine",
            "GitHub fine-grained PAT",
            "GitHub",
            r"github_pat_[A-Za-z0-9_]{80,}",
            "github",
            "pat",
            "critical",
            _GITHUB,
        ),
        _rule(
            "github_oauth",
            "GitHub OAuth token",
            "GitHub",
            r"gho_[A-Za-z0-9]{36}",
            "github",
            "oauth_access",
            "critical",
            _GITHUB,
        ),
        _rule(
            "github_user",
            "GitHub user-to-server token",
            "GitHub",
            r"ghu_[A-Za-z0-9]{36}",
            "github",
            "pat",
            "critical",
            _GITHUB,
        ),
        _rule(
            "github_server",
            "GitHub server-to-server token",
            "GitHub",
            r"ghs_[A-Za-z0-9]{36}",
            "github",
            "pat",
            "high",
            _GITHUB,
        ),
        _rule(
            "github_refresh",
            "GitHub refresh token",
            "GitHub",
            r"ghr_[A-Za-z0-9]{36}",
            None,
            "refresh_token",
            "critical",
            _GITHUB,
            skip_reason="refresh token: not sent",
        ),
        _rule(
            "gitlab",
            "GitLab PAT",
            "GitLab",
            r"glpat-[A-Za-z0-9_\-]{20,}",
            "gitlab",
            "pat",
            "critical",
            "https://gitlab.com/-/user_settings/personal_access_tokens",
        ),
        _rule(
            "npm",
            "npm token",
            "npm",
            r"npm_[A-Za-z0-9]{36}",
            "npm",
            "pat",
            "critical",
            "https://www.npmjs.com/settings/~/tokens",
        ),
        _rule(
            "pypi",
            "PyPI API token",
            "PyPI",
            r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}",
            None,
            "pat",
            "critical",
            "https://pypi.org/manage/account/",
            skip_reason="no free read-only endpoint that does not upload",
        ),
        _rule(
            "dockerhub",
            "Docker Hub PAT",
            "Docker Hub",
            r"dckr_pat_[A-Za-z0-9_\-]{20,}",
            "dockerhub",
            "pat",
            "high",
            "https://hub.docker.com/settings/security",
        ),
        _rule(
            "aws_access",
            "AWS access key id",
            "AWS",
            r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])",
            None,
            "api_key",
            "critical",
            "https://console.aws.amazon.com/iam/home#/security_credentials",
            skip_reason="needs the secret key pair",
        ),
        _rule(
            "aws_secret",
            "AWS secret access key",
            "AWS",
            r"(?i:aws_secret_access_key)[\"'\s]*[:=][\"'\s]*([A-Za-z0-9/+=]{40})",
            None,
            "password",
            "critical",
            "https://console.aws.amazon.com/iam/home#/security_credentials",
            value_group=1,
            skip_reason="secret is not sent",
        ),
        _rule(
            "slack",
            "Slack token",
            "Slack",
            r"xox[baprs]-[A-Za-z0-9\-]{10,}",
            "slack",
            "api_key",
            "critical",
            "https://api.slack.com/apps",
        ),
        _rule(
            "stripe_live",
            "Stripe live secret",
            "Stripe",
            r"(?<![A-Za-z0-9])(?:sk|rk)_live_[A-Za-z0-9]{20,}",
            "stripe",
            "api_key",
            "critical",
            "https://dashboard.stripe.com/apikeys",
        ),
        _rule(
            "stripe_test",
            "Stripe test secret",
            "Stripe",
            r"(?<![A-Za-z0-9])(?:sk|rk)_test_[A-Za-z0-9]{20,}",
            "stripe",
            "api_key",
            "medium",
            "https://dashboard.stripe.com/apikeys",
        ),
        _rule(
            "telegram",
            "Telegram bot token",
            "Telegram",
            r"(?<![0-9])[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}",
            "telegram",
            "bot_token",
            "critical",
            "https://t.me/botfather",
        ),
        _rule(
            "discord_webhook",
            "Discord webhook",
            "Discord",
            r"discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]{60,}",
            "discord_webhook",
            "webhook",
            "high",
            "https://discord.com/developers/applications",
        ),
        _rule(
            "discord_bot",
            "Discord bot token",
            "Discord",
            r"(?i:discord[_-]?(?:bot)?[_-]?(?:token|key)?)[\"'\s:=]{1,12}"
            r"([MNO][A-Za-z0-9_\-]{23}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27})",
            "discord_bot",
            "bot_token",
            "critical",
            "https://discord.com/developers/applications",
            value_group=1,
        ),
        _rule(
            "supabase_pat",
            "Supabase access token",
            "Supabase",
            r"sbp_[a-f0-9]{40}",
            "supabase",
            "pat",
            "high",
            "https://supabase.com/dashboard/account/tokens",
        ),
        _rule(
            "supabase_secret",
            "Supabase secret key",
            "Supabase",
            r"sb_secret_[A-Za-z0-9_\-]{20,}",
            None,
            "api_key",
            "critical",
            "https://supabase.com/dashboard/account/tokens",
            skip_reason="needs the project URL",
        ),
        _rule(
            "vercel",
            "Vercel token",
            "Vercel",
            r"vcp_[A-Za-z0-9]{20,}",
            "vercel",
            "pat",
            "high",
            "https://vercel.com/account/tokens",
        ),
        _rule(
            "netlify",
            "Netlify token",
            "Netlify",
            r"(?<![A-Za-z0-9\\])nf[pcoub]_[A-Za-z0-9]{20,}",
            "netlify",
            "pat",
            "high",
            "https://app.netlify.com/user/applications",
        ),
        _rule(
            "figma",
            "Figma PAT",
            "Figma",
            r"figd_[A-Za-z0-9_\-]{30,}",
            "figma",
            "pat",
            "high",
            "https://www.figma.com/settings",
        ),
        _rule(
            "posthog",
            "PostHog personal key",
            "PostHog",
            r"phx_[A-Za-z0-9]{30,}",
            "posthog",
            "pat",
            "high",
            "https://us.posthog.com/settings/user-api-keys",
        ),
        _rule(
            "notion",
            "Notion token",
            "Notion",
            r"ntn_[A-Za-z0-9]{40,}",
            "notion",
            "api_key",
            "high",
            "https://www.notion.so/my-integrations",
        ),
        _rule(
            "notion_secret",
            "Notion integration token",
            "Notion",
            r"secret_[A-Za-z0-9]{43}",
            "notion",
            "api_key",
            "high",
            "https://www.notion.so/my-integrations",
            requires_context=True,
            context_family="notion",
        ),
        _rule(
            "linear",
            "Linear API key",
            "Linear",
            r"lin_api_[A-Za-z0-9]{40}",
            "linear",
            "api_key",
            "high",
            "https://linear.app/settings/api",
        ),
        _rule(
            "sendgrid",
            "SendGrid key",
            "SendGrid",
            r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}",
            "sendgrid",
            "api_key",
            "critical",
            "https://app.sendgrid.com/settings/api_keys",
        ),
        _rule(
            "cloudflare",
            "Cloudflare API token",
            "Cloudflare",
            r"cfut_[A-Za-z0-9_\-]{30,}",
            "cloudflare",
            "api_key",
            "critical",
            "https://dash.cloudflare.com/profile/api-tokens",
        ),
        _rule(
            "digitalocean",
            "DigitalOcean token",
            "DigitalOcean",
            r"dop_v1_[a-f0-9]{64}",
            "digitalocean",
            "pat",
            "critical",
            "https://cloud.digitalocean.com/account/api/tokens",
        ),
        _rule(
            "sentry",
            "Sentry auth token",
            "Sentry",
            r"sntrys_[A-Za-z0-9_\-]{20,}",
            "sentry",
            "pat",
            "high",
            "https://sentry.io/settings/account/api/auth-tokens/",
        ),
        _rule(
            "twilio_sid",
            "Twilio account SID",
            "Twilio",
            r"(?i:twilio[_-]?(?:account[_-]?)?sid)[\"'\s:=]{1,8}(AC[a-f0-9]{32})",
            None,
            "api_key",
            "medium",
            "https://console.twilio.com/",
            value_group=1,
            skip_reason="needs the account SID and auth token together",
        ),
        _rule(
            "twilio_auth",
            "Twilio auth token",
            "Twilio",
            r"(?i:twilio[_-]?(?:auth[_-]?)?token)[\"'\s:=]{1,8}([a-f0-9]{32})",
            None,
            "password",
            "critical",
            "https://console.twilio.com/",
            value_group=1,
            skip_reason="needs the account SID and auth token together",
        ),
        _rule(
            "private_key",
            "Private key",
            "local",
            r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY"
            r"(?: BLOCK)?-----",
            None,
            "private_key",
            "critical",
            "",
            pem_block=True,
            skip_reason="key file, not an API token",
        ),
        _rule(
            "jwt",
            "JSON Web Token",
            "jwt",
            r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\."
            r"[A-Za-z0-9_\-]{10,}(?![A-Za-z0-9_\-])",
            None,
            "oauth_access",
            "low",
            "",
            skip_reason="report only",
        ),
        _rule(
            "database_url",
            "Database URL with password",
            "database",
            r"(?i:\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|"
            r"amqps?|ftp|sftp)://)([^:@\s/'\"`]{1,64}):([^@\s/'\"`]{4,128})@"
            r"([A-Za-z0-9.\-_]{1,80}))",
            None,
            "password",
            "critical",
            "",
            value_group=3,
            skip_reason="password is not sent to the host",
        ),
        _rule(
            "generic_sk_hex32",
            "Generic sk- hex key",
            "unknown",
            r"(?<![A-Za-z0-9_\-])sk-[a-f0-9]{32}(?![A-Za-z0-9])",
            None,
            "api_key",
            "high",
            "",
            requires_context=True,
            context_family="sk",
            skip_reason="provider unknown from context: not sent anywhere",
        ),
        _rule(
            "generic_sk_48",
            "Generic sk- key",
            "unknown",
            r"(?<![A-Za-z0-9_\-])sk-[A-Za-z0-9]{48}(?![A-Za-z0-9])",
            None,
            "api_key",
            "high",
            "",
            requires_context=True,
            context_family="sk",
            skip_reason="provider unknown from context: not sent anywhere",
        ),
    ]
    seen: set[str] = set()
    for rule in rules:
        if rule.id in seen:
            raise RuntimeError(f"duplicate rule id {rule.id}")
        seen.add(rule.id)
        if rule.kind == "refresh_token" and rule.verifier is not None:
            raise RuntimeError(f"refresh token {rule.id} has a verifier")
    return tuple(rules)


RULES: tuple[Rule, ...] = _build()
RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}


_HINT_OVERRIDES: dict[str, tuple[tuple[bytes, ...], bool]] = {
    "openai_legacy": ((b"T3BlbkFJ",), False),
    "mistral": ((b"mistral",), True),
    "aws_access": ((b"AKIA", b"ASIA"), False),
    "aws_secret": ((b"aws_secret_access_key",), True),
    "stripe_live": ((b"_live_",), False),
    "stripe_test": ((b"_test_",), False),
    "telegram": ((b":AA",), False),
    "discord_webhook": ((b"/api/webhooks/",), False),
    "discord_bot": ((b"discord",), True),
    "netlify": ((b"nfp_", b"nfc_", b"nfo_", b"nfu_", b"nfb_"), False),
    "slack": ((b"xox",), False),
    "twilio_sid": ((b"twilio",), True),
    "twilio_auth": ((b"twilio",), True),
    "private_key": ((b"PRIVATE KEY",), False),
    "jwt": ((b"eyJ",), False),
    "database_url": ((b"://",), False),
}
_LOOKBEHIND = re.compile(r"^\(\?<[!=](?:\\.|\[(?:\\.|[^\]])*\]|[^)])*\)")
_STOP = set("[](){}*+?|.^$")
_QUANT = set("{*+?")


def _literal_prefix(pattern: str) -> bytes:
    """Return the literal text every match of ``pattern`` starts with."""
    rest = _LOOKBEHIND.sub("", pattern, count=1)
    out: list[str] = []
    index = 0
    while index < len(rest):
        char = rest[index]
        if char == "\\":
            nxt = rest[index + 1 : index + 2]
            if not nxt or nxt.isalnum():
                break
            out.append(nxt)
            index += 2
        elif char in _STOP:
            break
        else:
            out.append(char)
            index += 1
        if index < len(rest) and rest[index] in _QUANT and out:
            out.pop()
            break
    return "".join(out).encode("ascii")


@dataclass(frozen=True)
class Hint:
    """Literal substrings; a rule can only match data that contains one of them."""

    needles: tuple[bytes, ...]
    case_insensitive: bool = False


def _hint(rule: Rule) -> Hint:
    override = _HINT_OVERRIDES.get(rule.id)
    if override is not None:
        return Hint(override[0], override[1])
    prefix = _literal_prefix(rule.regex.pattern.decode("ascii"))
    if len(prefix) < 3:
        raise RuntimeError(f"rule {rule.id} needs an explicit hint")
    return Hint((prefix,))


HINTS: dict[str, Hint] = {rule.id: _hint(rule) for rule in RULES}


def may_match(rule: Rule, data: bytes, lowered: bytes) -> bool:
    """Cheap literal check before running ``rule.regex`` on ``data``."""
    hint = HINTS[rule.id]
    haystack = lowered if hint.case_insensitive else data
    return any(needle in haystack for needle in hint.needles)


_BEFORE = 64
_AFTER = 4096
_MAX_WINDOWS = 100_000


def hint_windows(rule: Rule, data: bytes, lowered: bytes) -> list[tuple[int, int]] | None:
    """Return merged byte windows around hint hits, or None to scan all of ``data``.

    Every match of a rule contains one of its needles, so a match lies inside a
    window unless it is longer than the window. The caller rescans the whole
    buffer when a match touches a window edge.
    """
    hint = HINTS[rule.id]
    haystack = lowered if hint.case_insensitive else data
    spans: list[tuple[int, int]] = []
    for needle in hint.needles:
        pos = haystack.find(needle)
        while pos != -1:
            spans.append((max(0, pos - _BEFORE), min(len(data), pos + len(needle) + _AFTER)))
            if len(spans) > _MAX_WINDOWS:
                return None
            pos = haystack.find(needle, pos + 1)
    spans.sort()
    merged: list[tuple[int, int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged
