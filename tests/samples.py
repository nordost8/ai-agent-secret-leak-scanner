"""Runtime-built stand-ins for secrets.

Pieces are concatenated so this file never contains a contiguous secret-shaped
literal. The repository scan test depends on that.
"""

from __future__ import annotations


def alphabet(length: int, start: str = "abcdefghij") -> str:
    """Repeat a short alphabet until ``length`` characters."""
    if len(start) < 4:
        raise RuntimeError("alphabet seed is too short")
    copies = (length // len(start)) + 1
    return (start * copies)[:length]


def hexish(length: int) -> str:
    """Hex-looking characters that are not the placeholder sequence."""
    return alphabet(length, "abcd9876")


def upper(length: int) -> str:
    """Uppercase characters for access-key ids."""
    return alphabet(length, "ABCDEFGH23456789")


def blob(*parts: str) -> str:
    """Join parts at runtime."""
    return "".join(parts)


def _legacy_marker() -> str:
    return "T3" + "Blbk" + "FJ"


def _pem(kind: str) -> str:
    begin = blob("-----BEGIN ", kind, " PRIVATE KEY-----")
    end = blob("-----END ", kind, " PRIVATE KEY-----")
    return begin + "\n" + alphabet(48) + "\n" + end + "\n"


def cases() -> dict[str, tuple[str, str]]:
    """Return ``rule id -> (matching text, non-matching text)``."""
    a = alphabet
    h = hexish
    return {
        "anthropic_api": (
            blob("sk-", "ant-", "api", "03-", a(90)),
            blob("sk-", "ant-", "api", "03-", a(10)),
        ),
        "anthropic_admin": (
            blob("sk-", "ant-", "admin", "03-", a(70)),
            blob("sk-", "ant-", "admin", "xx-", a(70)),
        ),
        "anthropic_oauth": (
            blob("sk-", "ant-", "oat", "03-", a(70)),
            blob("sk-", "ant-", "oat", "03-", a(10)),
        ),
        "anthropic_refresh": (
            blob("sk-", "ant-", "ort", "03-", a(70)),
            blob("sk-", "ant-", "ort", "03-", a(10)),
        ),
        "openai_project": (
            blob("sk-", "proj-", a(48)),
            blob("sk-", "proj-", a(8)),
        ),
        "openai_svcacct": (
            blob("sk-", "svcacct-", a(48)),
            blob("sk-", "svcacct-", a(8)),
        ),
        "openai_admin": (
            blob("sk-", "admin-", a(48)),
            blob("sk-", "admin-", a(8)),
        ),
        "openai_legacy": (
            blob("sk-", a(20, "abcDEF1234"), _legacy_marker(), a(20, "xyz789ABCD")),
            blob("sk-", a(20, "abcDEF1234"), "notmarker", a(20, "xyz789ABCD")),
        ),
        "openrouter": (
            blob("sk-", "or-", "v1-", h(64)),
            blob("sk-", "or-", "v1-", h(10)),
        ),
        "xai": (blob("xai-", a(80)), blob("xai-", a(10))),
        "groq": (blob("gsk_", a(52)), blob("gsk_", a(10))),
        "perplexity": (blob("pplx-", a(48)), blob("pplx-", a(8))),
        "mistral": (
            blob("MISTRAL_API_KEY=", a(32)),
            a(32),
        ),
        "google_api": (blob("AIza", a(35)), blob("AIza", a(10))),
        "google_oauth_secret": (blob("GOCSPX-", a(28)), blob("GOCSPX-", a(8))),
        "google_refresh": (blob("1//0", a(70)), blob("1//0", a(10))),
        "huggingface": (blob("hf_", a(36)), blob("hf_", a(8))),
        "replicate": (blob("r8_", a(37)), blob("r8_", a(10))),
        "github_classic": (blob("ghp_", a(36)), blob("ghp_", a(8))),
        "github_fine": (blob("github_pat_", a(82)), blob("github_pat_", a(10))),
        "github_oauth": (blob("gho_", a(36)), blob("gho_", a(8))),
        "github_user": (blob("ghu_", a(36)), blob("ghu_", a(8))),
        "github_server": (blob("ghs_", a(36)), blob("ghs_", a(8))),
        "github_refresh": (blob("ghr_", a(36)), blob("ghr_", a(8))),
        "gitlab": (blob("glpat-", a(24)), blob("glpat-", a(6))),
        "npm": (blob("npm_", a(36)), blob("npm_", a(8))),
        "pypi": (
            blob("pypi-", "AgEI", "cHlwaS5vcmc", a(60)),
            blob("pypi-", "AgEI", "cHlwaS5vcmc", a(8)),
        ),
        "dockerhub": (blob("dckr_pat_", a(28)), blob("dckr_pat_", a(6))),
        "aws_access": (blob("AKIA", upper(16)), blob("AKIA", upper(8))),
        "aws_secret": (
            blob("aws_secret_access_key=", a(40)),
            a(40),
        ),
        "slack": (blob("xoxb-", a(24)), blob("xoxz-", a(24))),
        "stripe_live": (blob("sk_live_", a(24)), blob("sk_live_", a(6))),
        "stripe_test": (blob("sk_test_", a(24)), blob("sk_test_", a(6))),
        "telegram": (
            blob("12345678", ":AA", a(33)),
            blob("12345678", ":AB", a(33)),
        ),
        "discord_webhook": (
            blob("discord.com/api/webhooks/", "12345", "/", a(68)),
            blob("discord.com/api/webhooks/", "12345", "/", a(8)),
        ),
        "discord_bot": (
            blob(
                "discord_bot_token=",
                "M",
                a(23),
                ".",
                a(6),
                ".",
                a(27),
            ),
            blob("M", a(23), ".", a(6), ".", a(27)),
        ),
        "supabase_pat": (blob("sbp_", h(40)), blob("sbp_", h(10))),
        "supabase_secret": (blob("sb_secret_", a(24)), blob("sb_secret_", a(6))),
        "vercel": (blob("vcp_", a(24)), blob("vcp_", a(6))),
        "netlify": (blob("nfp_", a(24)), blob("nfp_", a(6))),
        "figma": (blob("figd_", a(36)), blob("figd_", a(8))),
        "posthog": (blob("phx_", a(36)), blob("phx_", a(8))),
        "notion": (blob("ntn_", a(46)), blob("ntn_", a(8))),
        "notion_secret": (blob("secret_", a(43)), blob("secret_", a(10))),
        "linear": (blob("lin_api_", a(40)), blob("lin_api_", a(8))),
        "sendgrid": (
            blob("SG.", a(22), ".", a(43)),
            blob("SG.", a(8), ".", a(8)),
        ),
        "cloudflare": (blob("cfut_", a(36)), blob("cfut_", a(8))),
        "digitalocean": (blob("dop_v1_", h(64)), blob("dop_v1_", h(8))),
        "sentry": (blob("sntrys_", a(24)), blob("sntrys_", a(6))),
        "twilio_sid": (
            blob("twilio_account_sid=", "AC", h(32)),
            blob("AC", h(32)),
        ),
        "twilio_auth": (
            blob("twilio_auth_token=", h(32)),
            h(32),
        ),
        "private_key": (
            _pem("OPENSSH"),
            blob("-----BEGIN ", "PUBLIC KEY-----"),
        ),
        "jwt": (
            blob("eyJ", a(12), ".", "eyJ", a(12), ".", a(12)),
            blob("eyJ", a(4), ".", "eyJ", a(4), ".", a(4)),
        ),
        "database_url": (
            blob("postgres://appuser:", a(12), "@db.internal/app"),
            "postgres://db.internal/app",
        ),
        "generic_sk_hex32": (
            blob("sk-", h(32)),
            blob("sk-", h(31)),
        ),
        "generic_sk_48": (
            blob("sk-", a(48, "ghijklmnop")),
            blob("sk-", a(20, "ghijklmnop")),
        ),
    }
