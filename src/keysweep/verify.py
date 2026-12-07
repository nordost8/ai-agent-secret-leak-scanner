"""Opt-in provider checks.

Refresh tokens are never sent. A generic ``sk-`` value is sent only when the
variable name or file path names one provider. Raw values are re-read from
disk for the request and are not written back to the run.
"""

from __future__ import annotations

import base64
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass

from keysweep.models import Finding
from keysweep.patterns import RULES_BY_ID
from keysweep.scan import reread_secret
from keysweep.util.jsonio import as_dict, as_list, as_str, parse_json
from keysweep.util.mask import scrub

_SSL = ssl.create_default_context()
_UA = "keysweep/0.1.0"


@dataclass
class Verdict:
    """A provider check that is safe to store."""

    status: str
    info: str = ""
    account: str = ""
    scopes: str = ""
    noise: bool = False
    provider: str = ""


def http_request(
    url: str,
    headers: Mapping[str, str] | None = None,
    method: str = "GET",
    data: bytes | None = None,
    timeout: float = 12.0,
) -> tuple[int | None, dict[str, str], bytes]:
    """Perform one HTTP request. Network errors return a null status code."""
    merged = {"User-Agent": _UA, "Accept": "application/json"}
    if headers:
        merged.update(headers)
    request = urllib.request.Request(url, data=data, headers=merged, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=_SSL) as response:
            code = int(response.status)
            got = {key.lower(): value for key, value in response.headers.items()}
            return code, got, response.read(300_000)
    except urllib.error.HTTPError as exc:
        got = {}
        if exc.headers is not None:
            got = {key.lower(): value for key, value in exc.headers.items()}
        payload = exc.read(20_000)
        return int(exc.code), got, payload
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, {}, str(exc).encode("utf-8", "replace")


def pause() -> None:
    """Wait between provider calls."""
    time.sleep(0.3)


def _status(code: int | None, *, dead: tuple[int, ...] = (401, 403)) -> str:
    if code == 200:
        return "LIVE"
    if code in dead:
        return "DEAD"
    return "UNKNOWN"


def _http_info(code: int | None, status: str) -> str:
    if code == 429:
        return "http 429 rate-limited"
    if code is None:
        return "request failed"
    if status == "UNKNOWN":
        return f"http {code}"
    return ""


def _json(body: bytes) -> dict[str, object]:
    return as_dict(parse_json(body))


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": "Bearer " + token}


def _verdict(
    code: int | None,
    *,
    info: str = "",
    account: str = "",
    scopes: str = "",
    dead: tuple[int, ...] = (401, 403),
    noise: bool = False,
) -> Verdict:
    status = _status(code, dead=dead)
    detail = info or _http_info(code, status)
    return Verdict(status, info=detail, account=account, scopes=scopes, noise=noise)


def _anthropic_api(token: str) -> Verdict:
    code, headers, _body = http_request(
        "https://api.anthropic.com/v1/models?limit=1",
        {"x-api-key": token, "anthropic-version": "2023-06-01"},
    )
    account = headers.get("anthropic-organization-id", "") if code == 200 else ""
    return _verdict(code, account=account)


def _anthropic_admin(token: str) -> Verdict:
    code, _headers, body = http_request(
        "https://api.anthropic.com/v1/organizations/me",
        {"x-api-key": token, "anthropic-version": "2023-06-01"},
    )
    return _verdict(code, account=as_str(_json(body).get("name")) if code == 200 else "")


def _anthropic_oauth(token: str) -> Verdict:
    code, _headers, body = http_request(
        "https://api.anthropic.com/api/oauth/profile",
        {"Authorization": "Bearer " + token, "anthropic-beta": "oauth-2025-04-20"},
    )
    data = _json(body)
    account_obj = as_dict(data.get("account"))
    org = as_dict(data.get("organization"))
    email = as_str(account_obj.get("email_address")) or as_str(account_obj.get("email"))
    info = ""
    if code == 200:
        info = f"org={as_str(org.get('name'))} type={as_str(org.get('organization_type'))}"
    return _verdict(code, info=info, account=email)


def _openai(token: str) -> Verdict:
    code, headers, body = http_request("https://api.openai.com/v1/models", _bearer(token))
    parts: list[str] = []
    for key in ("openai-organization", "openai-project"):
        if headers.get(key):
            parts.append(f"{key}={headers[key]}")
    if code == 200:
        parts.append(f"{len(as_list(_json(body).get('data')))} models")
    return _verdict(code, info=" ".join(parts), account=headers.get("openai-organization", ""))


def _openai_admin(token: str) -> Verdict:
    code, _headers, body = http_request(
        "https://api.openai.com/v1/organization/projects?limit=5",
        _bearer(token),
    )
    names = [as_str(as_dict(item).get("name")) for item in as_list(_json(body).get("data"))]
    shown = ", ".join(name for name in names if name)
    return _verdict(code, info=shown)


def _openrouter(token: str) -> Verdict:
    code, _headers, body = http_request("https://openrouter.ai/api/v1/key", _bearer(token))
    data = as_dict(_json(body).get("data"))
    info = ""
    if code == 200:
        info = f"label={as_str(data.get('label'))} limit={as_str(data.get('limit'))}"
    return _verdict(code, info=info, account=as_str(data.get("label")))


def _xai(token: str) -> Verdict:
    code, _headers, body = http_request("https://api.x.ai/v1/api-key", _bearer(token))
    data = _json(body)
    info = ""
    if code == 200:
        info = f"team={as_str(data.get('team_id'))}"
    return _verdict(code, info=info, account=as_str(data.get("name")))


def _groq(token: str) -> Verdict:
    code, _headers, _body = http_request("https://api.groq.com/openai/v1/models", _bearer(token))
    return _verdict(code)


def _mistral(token: str) -> Verdict:
    code, _headers, _body = http_request("https://api.mistral.ai/v1/models", _bearer(token))
    return _verdict(code)


def _deepseek(token: str) -> Verdict:
    code, _headers, body = http_request("https://api.deepseek.com/user/balance", _bearer(token))
    infos = as_list(_json(body).get("balance_infos"))
    text = ", ".join(
        (
            f"{as_str(as_dict(item).get('total_balance'))} {as_str(as_dict(item).get('currency'))}"
        ).strip()
        for item in infos
    )
    return _verdict(code, info=text if code == 200 else "")


def _moonshot(token: str) -> Verdict:
    code: int | None = None
    for host in ("https://api.moonshot.ai", "https://api.moonshot.cn"):
        code, _headers, body = http_request(host + "/v1/users/me/balance", _bearer(token))
        if code == 200:
            data = as_dict(_json(body).get("data"))
            return Verdict("LIVE", info=host, account=as_str(data.get("available_balance")))
    return _verdict(code)


def _dashscope(token: str) -> Verdict:
    code: int | None = None
    for host in ("https://dashscope-intl.aliyuncs.com", "https://dashscope.aliyuncs.com"):
        code, _headers, _body = http_request(host + "/compatible-mode/v1/models", _bearer(token))
        if code == 200:
            return Verdict("LIVE", info=host)
    return _verdict(code)


def _google(token: str) -> Verdict:
    code, _headers, body = http_request(
        "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1&key=" + token
    )
    error = as_dict(_json(body).get("error"))
    reasons: list[str] = []
    for item in as_list(error.get("errors")) if error else []:
        reason = as_str(as_dict(item).get("reason"))
        if reason:
            reasons.append(reason)
    message = as_str(error.get("message")) if error else ""
    detail = " ".join(reasons) or message
    if code == 200:
        return Verdict("LIVE", info="Gemini API")
    upper = (detail + " " + message).upper()
    if "API_KEY_INVALID" in upper or "EXPIRED" in upper:
        return Verdict("DEAD", info=detail)
    if code == 403:
        return Verdict("LIVE", info=detail or "other Google APIs", noise=True)
    return _verdict(code, info=detail, dead=(400,))


def _huggingface(token: str) -> Verdict:
    code, _headers, body = http_request("https://huggingface.co/api/whoami-v2", _bearer(token))
    data = _json(body)
    auth = as_dict(as_dict(data.get("auth")).get("accessToken"))
    info = ""
    if code == 200:
        info = f"token={as_str(auth.get('displayName'))} role={as_str(auth.get('role'))}"
    return _verdict(code, info=info, account=as_str(data.get("name")))


def _replicate(token: str) -> Verdict:
    code, _headers, body = http_request("https://api.replicate.com/v1/account", _bearer(token))
    return _verdict(code, account=as_str(_json(body).get("username")) if code == 200 else "")


def _github(token: str) -> Verdict:
    code, headers, body = http_request(
        "https://api.github.com/user",
        {"Authorization": "token " + token, "Accept": "application/vnd.github+json"},
    )
    if code == 200:
        scopes = headers.get("x-oauth-scopes", "fine-grained")
        expiry = headers.get("github-authentication-token-expiration", "")
        info = f"expires={expiry}" if expiry else ""
        return Verdict("LIVE", info=info, account=as_str(_json(body).get("login")), scopes=scopes)
    if code == 403 and token.startswith("ghs_"):
        return Verdict("LIVE", info="app installation token (http 403)")
    return _verdict(code, dead=(401,))


def _gitlab(token: str) -> Verdict:
    code, _headers, body = http_request(
        "https://gitlab.com/api/v4/personal_access_tokens/self",
        {"PRIVATE-TOKEN": token},
    )
    data = _json(body)
    scopes = ", ".join(as_str(item) for item in as_list(data.get("scopes")) if as_str(item))
    info = f"expires={as_str(data.get('expires_at'))}" if code == 200 else ""
    return _verdict(code, info=info, account=as_str(data.get("name")), scopes=scopes)


def _npm(token: str) -> Verdict:
    code, _headers, body = http_request(
        "https://registry.npmjs.org/-/whoami",
        _bearer(token),
    )
    return _verdict(code, account=as_str(_json(body).get("username")) if code == 200 else "")


def _slack(token: str) -> Verdict:
    code, _headers, body = http_request(
        "https://slack.com/api/auth.test",
        _bearer(token),
        method="POST",
    )
    data = _json(body)
    if data.get("ok") is True:
        return Verdict(
            "LIVE",
            account=as_str(data.get("user")),
            info=as_str(data.get("team")),
        )
    error = as_str(data.get("error"))
    if error in {"invalid_auth", "token_revoked", "account_inactive", "not_authed"}:
        return Verdict("DEAD", info=error)
    if code is None:
        return Verdict("UNKNOWN", info="request failed")
    return Verdict("UNKNOWN", info=error or f"http {code}")


def _stripe(token: str) -> Verdict:
    basic = base64.b64encode((token + ":").encode("utf-8")).decode("ascii")
    code, _headers, body = http_request(
        "https://api.stripe.com/v1/account",
        {"Authorization": "Basic " + basic},
    )
    data = _json(body)
    profile = as_dict(data.get("business_profile"))
    if code == 200:
        return Verdict("LIVE", account=as_str(data.get("id")), info=as_str(profile.get("name")))
    if code == 403:
        return Verdict("LIVE", info="restricted key")
    return _verdict(code, dead=(401,))


def _telegram(token: str) -> Verdict:
    code, _headers, body = http_request("https://api.telegram.org/bot" + token + "/getMe")
    result = as_dict(_json(body).get("result"))
    account = ""
    if code == 200:
        account = "@" + as_str(result.get("username"))
    return _verdict(code, account=account, dead=(401, 404))


def _discord_webhook(token: str) -> Verdict:
    url = token if token.startswith("https://") else "https://" + token
    code, _headers, body = http_request(url)
    data = _json(body)
    return _verdict(
        code,
        account=as_str(data.get("name")) if code == 200 else "",
        info=as_str(data.get("guild_id")) if code == 200 else "",
        dead=(401, 404),
    )


def _discord_bot(token: str) -> Verdict:
    code, _headers, body = http_request(
        "https://discord.com/api/v10/users/@me",
        {"Authorization": "Bot " + token},
    )
    data = _json(body)
    return _verdict(code, account=as_str(data.get("username")) if code == 200 else "")


def _supabase(token: str) -> Verdict:
    code, _headers, body = http_request("https://api.supabase.com/v1/projects", _bearer(token))
    parsed = parse_json(body)
    names: list[str] = []
    if isinstance(parsed, list):
        names = [as_str(as_dict(item).get("name")) for item in parsed]
    shown = ", ".join(name for name in names if name)
    return _verdict(code, info=shown)


def _vercel(token: str) -> Verdict:
    code, _headers, body = http_request("https://api.vercel.com/v2/user", _bearer(token))
    user = as_dict(_json(body).get("user"))
    return _verdict(
        code,
        account=as_str(user.get("username")) if code == 200 else "",
        info=as_str(user.get("email")) if code == 200 else "",
    )


def _netlify(token: str) -> Verdict:
    code, _headers, body = http_request("https://api.netlify.com/api/v1/user", _bearer(token))
    data = _json(body)
    return _verdict(code, account=as_str(data.get("email")) or as_str(data.get("full_name")))


def _figma(token: str) -> Verdict:
    code, _headers, body = http_request("https://api.figma.com/v1/me", {"X-Figma-Token": token})
    data = _json(body)
    return _verdict(code, account=as_str(data.get("handle")), info=as_str(data.get("email")))


def _posthog(token: str) -> Verdict:
    code: int | None = None
    for host in ("https://us.posthog.com", "https://eu.posthog.com"):
        code, _headers, body = http_request(host + "/api/users/@me/", _bearer(token))
        if code == 200:
            data = _json(body)
            org = as_dict(data.get("organization"))
            return Verdict("LIVE", account=as_str(data.get("email")), info=as_str(org.get("name")))
    return _verdict(code)


def _notion(token: str) -> Verdict:
    code, _headers, body = http_request(
        "https://api.notion.com/v1/users/me",
        {"Authorization": "Bearer " + token, "Notion-Version": "2022-06-28"},
    )
    data = _json(body)
    bot = as_dict(data.get("bot"))
    return _verdict(code, account=as_str(data.get("name")), info=as_str(bot.get("workspace_name")))


def _linear(token: str) -> Verdict:
    code, _headers, body = http_request(
        "https://api.linear.app/graphql",
        {"Authorization": token, "Content-Type": "application/json"},
        method="POST",
        data=b'{"query":"{viewer{email organization{name}}}"}',
    )
    viewer = as_dict(as_dict(_json(body).get("data")).get("viewer"))
    if viewer:
        org = as_dict(viewer.get("organization"))
        return Verdict("LIVE", account=as_str(viewer.get("email")), info=as_str(org.get("name")))
    return _verdict(code, dead=(400, 401))


def _sendgrid(token: str) -> Verdict:
    code, _headers, body = http_request("https://api.sendgrid.com/v3/scopes", _bearer(token))
    scopes = [as_str(item) for item in as_list(_json(body).get("scopes")) if as_str(item)]
    shown = f"{len(scopes)} scopes" if code == 200 else ""
    return _verdict(code, scopes=", ".join(scopes[:12]), info=shown)


def _cloudflare(token: str) -> Verdict:
    code, _headers, body = http_request(
        "https://api.cloudflare.com/client/v4/user/tokens/verify",
        _bearer(token),
    )
    result = as_dict(_json(body).get("result"))
    return _verdict(
        code,
        info=as_str(result.get("status")) if code == 200 else "",
        dead=(400, 401, 403),
    )


def _digitalocean(token: str) -> Verdict:
    code, _headers, body = http_request("https://api.digitalocean.com/v2/account", _bearer(token))
    account = as_dict(_json(body).get("account"))
    return _verdict(code, account=as_str(account.get("email")) or as_str(account.get("uuid")))


def _sentry(token: str) -> Verdict:
    code, _headers, body = http_request("https://sentry.io/api/0/organizations/", _bearer(token))
    parsed = parse_json(body)
    names: list[str] = []
    if isinstance(parsed, list):
        names = [as_str(as_dict(item).get("slug")) for item in parsed]
    return _verdict(code, info=", ".join(name for name in names if name))


def _dockerhub(token: str) -> Verdict:
    # Read-only probe. A PAT that Hub only accepts via a username exchange
    # comes back unknown or dead; we do not POST the token to mint a session.
    code, _headers, body = http_request("https://hub.docker.com/v2/user/self", _bearer(token))
    data = _json(body)
    return _verdict(code, account=as_str(data.get("username")) if code == 200 else "")


_VERIFIERS = {
    "anthropic_api": _anthropic_api,
    "anthropic_admin": _anthropic_admin,
    "anthropic_oauth": _anthropic_oauth,
    "openai": _openai,
    "openai_admin": _openai_admin,
    "openrouter": _openrouter,
    "xai": _xai,
    "groq": _groq,
    "mistral": _mistral,
    "deepseek": _deepseek,
    "moonshot": _moonshot,
    "dashscope": _dashscope,
    "google_api": _google,
    "huggingface": _huggingface,
    "replicate": _replicate,
    "github": _github,
    "gitlab": _gitlab,
    "npm": _npm,
    "slack": _slack,
    "stripe": _stripe,
    "telegram": _telegram,
    "discord_webhook": _discord_webhook,
    "discord_bot": _discord_bot,
    "supabase": _supabase,
    "vercel": _vercel,
    "netlify": _netlify,
    "figma": _figma,
    "posthog": _posthog,
    "notion": _notion,
    "linear": _linear,
    "sendgrid": _sendgrid,
    "cloudflare": _cloudflare,
    "digitalocean": _digitalocean,
    "sentry": _sentry,
    "dockerhub": _dockerhub,
}

# First match wins. Keywords are matched against variable names and paths.
_FAMILIES: dict[str, tuple[tuple[str, str, str], ...]] = {
    "sk": (
        ("DEEPSEEK", "deepseek", "DeepSeek"),
        ("MOONSHOT", "moonshot", "Moonshot"),
        ("KIMI", "moonshot", "Moonshot"),
        ("DASHSCOPE", "dashscope", "DashScope"),
        ("QWEN", "dashscope", "DashScope"),
        ("OPENAI", "openai", "OpenAI"),
        ("MISTRAL", "mistral", "Mistral"),
    ),
    "notion": (("NOTION", "notion", "Notion"),),
}


def _hint(finding: Finding) -> str:
    parts = list(finding.vars)
    parts.extend(hit.path for hit in finding.files)
    return " ".join(parts).upper()


def _guess(family: str, finding: Finding) -> tuple[str, str] | None:
    hint = _hint(finding)
    for keyword, verifier, provider in _FAMILIES.get(family, ()):
        if keyword in hint:
            return verifier, provider
    return None


def _apply(finding: Finding, verdict: Verdict, secret: str) -> None:
    finding.status = verdict.status
    finding.info = scrub(verdict.info, secret)
    finding.account = scrub(verdict.account, secret)
    finding.scopes = scrub(verdict.scopes, secret)
    finding.noise = verdict.noise
    if verdict.provider:
        finding.provider = verdict.provider


def verify_finding(finding: Finding) -> None:
    """Check one finding. Network runs only when a verifier is selected."""
    rule = RULES_BY_ID.get(finding.rule_id)
    if rule is None:
        _apply(finding, Verdict("NOT_CHECKED", "unknown rule"), "")
        return
    if finding.kind == "refresh_token" or rule.kind == "refresh_token":
        _apply(finding, Verdict("NOT_CHECKED", "refresh token: not sent"), "")
        return
    verifier_id = rule.verifier
    provider = ""
    if rule.requires_context:
        guessed = _guess(rule.context_family, finding)
        if guessed is None:
            _apply(
                finding,
                Verdict("NOT_CHECKED", "provider unknown from context: not sent anywhere"),
                "",
            )
            return
        verifier_id, provider = guessed
    if not verifier_id:
        _apply(finding, Verdict("NOT_CHECKED", rule.skip_reason or "no read-only check"), "")
        return
    checker = _VERIFIERS.get(verifier_id)
    if checker is None:
        _apply(finding, Verdict("NOT_CHECKED", "no read-only check"), "")
        return
    raw = reread_secret(rule, [hit.path for hit in finding.files], finding.sha256)
    if raw is None:
        _apply(finding, Verdict("NOT_CHECKED", "could not re-read value (file changed?)"), "")
        return
    secret = raw.decode("latin-1")
    try:
        verdict = checker(secret)
    except (OSError, ValueError, UnicodeError) as exc:
        verdict = Verdict("UNKNOWN", scrub(str(exc), secret) or "check failed")
    if provider:
        verdict.provider = provider
    verdict.info = scrub(verdict.info, secret)
    verdict.account = scrub(verdict.account, secret)
    verdict.scopes = scrub(verdict.scopes, secret)
    _apply(finding, verdict, secret)
    pause()


def verify_findings(findings: list[Finding]) -> None:
    """Verify findings in place."""
    for finding in findings:
        verify_finding(finding)
