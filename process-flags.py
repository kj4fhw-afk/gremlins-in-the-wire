#!/usr/bin/env python3
"""Apply Gremlins-in-the-Wire flag rules to one event. See flag-system.md."""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent
ET = ZoneInfo("America/New_York")

RESTRICTIVENESS = {
    "auto-close-duplicate": 3,
    "auto-close-strikes": 3,
    "logged-only": 2,
    "needs-review": 1,
    "priority-review": 1,
}

ISSUE_FIELD_ALIASES = {
    "claim id": "claim_id",
    "claim_id": "claim_id",
    "page": "page",
    "source url": "url",
    "source_url": "url",
    "what is wrong": "explanation",
    "explanation": "explanation",
}

CLAIM_ID_RE = re.compile(r"\b((?:slow|cables|hub|hearsay)-\d{2})\b", re.I)


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def save_json(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def first_existing(root: Path, *relatives: str, required: bool = True) -> Path:
    for rel in relatives:
        path = root / rel
        if path.exists():
            return path
    if required:
        raise FileNotFoundError(
            "None of these paths exist under {}: {}".format(root, relatives)
        )
    return root / relatives[0]


def layout(root: Path) -> dict[str, Path]:
    return {
        "config": first_existing(root, "flag-config.json"),
        "sources": first_existing(root, "sources.json", "site/sources.json"),
        "verified": first_existing(
            root, "verified-claims.json", "site/verified-claims.json"
        ),
        "claims": first_existing(root, "claims.json", "site/claims.json"),
        "log": first_existing(root, "flags/flags-log.json"),
        "hidden": first_existing(
            root,
            "hidden-claims.json",
            "site/hidden-claims.json",
            required=False,
        ),
    }


def parse_time(value: str | None) -> datetime:
    if not value:
        return datetime.now(ET)
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=ET)
    return dt.astimezone(ET)


def account_tier(profile: dict | None, now: datetime, cfg: dict) -> str:
    tiers = cfg["account_tiers"]
    if not profile or not profile.get("created_at"):
        return tiers.get("account_free_channel_tier", "too_new")
    created = parse_time(profile["created_at"])
    age_days = (now - created).days
    repos = int(profile.get("public_repos") or 0)
    followers = int(profile.get("followers") or 0)
    if age_days < int(tiers["too_new_under_days"]):
        return "too_new"
    if age_days >= int(tiers["established_min_days"]) and (
        repos >= int(tiers["established_min_public_repos"])
        or followers >= int(tiers["established_min_followers"])
    ):
        return "established"
    return "new_or_thin"


def url_is_trusted(url: str | None, sources: dict) -> bool:
    if not url:
        return False
    parsed = urlparse(url.strip())
    if not parsed.scheme or not parsed.netloc:
        return False
    host = parsed.netloc.lower()
    path = parsed.path or "/"
    normalized = f"{parsed.scheme.lower()}://{host}{path}"
    if parsed.query:
        normalized = f"{normalized}?{parsed.query}"
    for entry in sources.get("sources", []):
        prefix = entry.get("prefix", "").lower()
        if prefix and normalized.startswith(prefix):
            return True
    return False


def stricter(a: str | None, b: str | None) -> str | None:
    if a is None:
        return b
    if b is None:
        return a
    return a if RESTRICTIVENESS.get(a, 0) >= RESTRICTIVENESS.get(b, 0) else b


def sourceless_label(count: int, table: dict) -> str:
    if count >= 3:
        return table["3_or_more"]
    return table[str(count)]


def hides_in_window(
    log: dict,
    now: datetime,
    *,
    page: str | None = None,
    account: str | None = None,
    trusted: bool | None = None,
) -> int:
    """Count auto-hides in the rolling 24h window. trusted=True counts only trusted-source hides; False counts only non-trusted hides; None counts both."""
    cutoff = now - timedelta(hours=24)
    n = 0
    for ev in log.get("flags", []):
        if not ev.get("auto_hide"):
            continue
        if trusted is True and not ev.get("trusted"):
            continue
        if trusted is False and ev.get("trusted"):
            continue
        when = parse_time(ev.get("at"))
        if when < cutoff:
            continue
        if page is not None and ev.get("page") != page:
            continue
        if account is not None and ev.get("account") != account:
            continue
        n += 1
    return n


def trusted_hides_in_window(log: dict, now: datetime) -> int:
    counted = hides_in_window(log, now, trusted=True)
    if counted:
        return counted
    # Fallback for older log rows that recorded only trusted_source_auto_hides.
    cutoff = now - timedelta(hours=24)
    n = 0
    for ev in log.get("trusted_source_auto_hides", []):
        when = parse_time(ev.get("at"))
        if when >= cutoff:
            n += 1
    return n


def existing_caps_block(
    log: dict,
    now: datetime,
    cfg: dict,
    *,
    page: str | None,
    account: str | None,
) -> str | None:
    """Return a cap id if a non-trusted auto-hide would be blocked by existing_caps."""
    caps = cfg.get("existing_caps") or {}
    site_cap = int(caps.get("site_wide_auto_hide_24h") or 0)
    page_cap = int(caps.get("per_page_auto_hide_24h") or 0)
    account_cap = int(caps.get("per_account_auto_hide_24h") or 0)
    site_used = hides_in_window(log, now, trusted=False)
    page_used = hides_in_window(log, now, page=page, trusted=False) if page else 0
    account_used = hides_in_window(log, now, account=account, trusted=False) if account else 0
    if site_cap and site_used >= site_cap:
        return "cap_sitewide"
    if page and page_cap and page_used >= page_cap:
        return "cap_page"
    if account and account_cap and account_used >= account_cap:
        return "cap_account"
    return None


def parse_issue_body(body: str) -> dict:
    out: dict[str, str] = {}
    if not body:
        return out
    parts = re.split(r"^###\s+", body, flags=re.M)
    for part in parts:
        if not part.strip():
            continue
        lines = part.strip().splitlines()
        key = lines[0].strip().rstrip(":").lower()
        value = "\n".join(lines[1:]).strip()
        if value in ("_No response_", "None", "n/a", "N/A"):
            value = ""
        mapped = ISSUE_FIELD_ALIASES.get(key)
        if mapped and value:
            out[mapped] = value
    if not out.get("claim_id"):
        match = CLAIM_ID_RE.search(body)
        if match:
            out["claim_id"] = match.group(1).lower()
    if out.get("claim_id"):
        out["claim_id"] = out["claim_id"].strip().lower()
    return out


def lookup_claim(claims: dict, claim_id: str) -> dict:
    for item in claims.get("claims", []):
        if item.get("id") == claim_id:
            return item
    return {}


def issue_has_flag_label(issue: dict) -> bool:
    """True only when the GitHub issue has the exact label 'flag'."""
    for lab in issue.get("labels") or []:
        name = lab if isinstance(lab, str) else (lab or {}).get("name")
        if name == "flag":
            return True
    return False


def event_from_issue(issue: dict, github_user: dict | None, claims: dict) -> dict:
    parsed = parse_issue_body(issue.get("body") or "")
    claim_id = (parsed.get("claim_id") or "").strip().lower()
    meta = lookup_claim(claims, claim_id) if claim_id else {}
    page = parsed.get("page") or meta.get("page")
    hearsay = bool(meta.get("hearsay"))
    user = issue.get("user") or {}
    return {
        "claim_id": claim_id,
        "page": page,
        "account": user.get("login"),
        "url": parsed.get("url") or None,
        "github_user": github_user,
        "issue": issue.get("number"),
        "hearsay": hearsay,
        "page_kind": "hearsay" if hearsay else "guide",
        "explanation": parsed.get("explanation"),
    }


def decide(
    event: dict,
    cfg: dict,
    sources: dict,
    verified: dict,
    log: dict,
    now: datetime,
    claims: dict | None = None,
) -> dict:
    claim_id = event.get("claim_id") or ""
    account = event.get("account")
    url = event.get("url")
    meta = lookup_claim(claims or {}, claim_id) if claims is not None else {}
    page = event.get("page") or meta.get("page")
    page_kind = event.get("page_kind", "guide")
    verified_ids = {c["id"] for c in verified.get("claims", [])}
    is_verified = bool(event.get("verified")) or claim_id in verified_ids
    is_hearsay = (
        page_kind == "hearsay"
        or bool(event.get("hearsay"))
        or bool(meta.get("hearsay"))
        or (page or "").endswith("hearsay.html")
    )
    trusted = url_is_trusted(url, sources)
    tier = account_tier(event.get("github_user"), now, cfg)
    profile = event.get("github_user") or {}
    age_days = None
    if profile.get("created_at"):
        age_days = (now - parse_time(profile["created_at"])).days

    prior = log.get("flags", [])
    strikes = sum(
        1
        for f in prior
        if f.get("account") == account
        and f.get("claim_id") == claim_id
        and f.get("review_result") == "rejected"
    )
    sourceless_on_claim = sum(
        1
        for f in prior
        if f.get("claim_id") == claim_id
        and f.get("is_verified")
        and not f.get("trusted")
    )
    sourceless_by_account = sum(
        1
        for f in prior
        if f.get("account") == account
        and f.get("is_verified")
        and not f.get("trusted")
    )

    labels: list[str] = []
    auto_hide = False
    auto_close = False
    comment = None
    reasons: list[str] = []
    cap_blocked = None

    outcome = None
    strike_limit = int(cfg["strikes"]["rejected_flags_per_account_per_claim"])
    if account and strikes >= strike_limit:
        outcome = "auto-close-strikes"
        auto_close = True
        comment = (
            "Thanks for the flag. Three earlier flags from this account on this claim "
            "were reviewed and not accepted, so later flags from this account on this "
            "claim are closed. If you have a new link from the site's trusted-source "
            "list, an operator can reopen the report."
        )
        reasons.append("three_strikes")

    if not trusted and is_verified and not auto_close:
        per_claim = sourceless_on_claim + 1
        per_account = sourceless_by_account + 1
        tables = cfg["sourceless_or_untrusted_on_verified"]
        label_claim = sourceless_label(per_claim, tables["per_claim_including_current"])
        acc_table = tables["per_account_including_current"]
        if per_account >= 3:
            label_acc = acc_table["3_or_more"]
        elif per_account == 2:
            label_acc = acc_table["2"]
        else:
            label_acc = label_claim
        outcome = stricter(outcome, stricter(label_claim, label_acc))
        reasons.append(f"sourceless_claim={per_claim},account={per_account}")

    if trusted and not auto_close:
        reasons.append("trusted_url")
        if tier == "too_new":
            outcome = stricter(outcome, "needs-review")
            reasons.append("too_new_blocks_autohide")
        else:
            outcome = stricter(outcome, "priority-review")

    if not trusted and not is_verified and not auto_close and outcome is None:
        outcome = "needs-review"
        reasons.append("default_needs_review")

    if tier == "established" and outcome not in (
        "auto-close-strikes",
        "auto-close-duplicate",
        "logged-only",
    ):
        labels.append("established")
        if outcome in (None, "needs-review", "priority-review"):
            outcome = "priority-review"
        reasons.append("established")

    if tier == "too_new" and outcome not in (
        "auto-close-strikes",
        "auto-close-duplicate",
        "logged-only",
    ):
        outcome = "needs-review"
        reasons.append("too_new_label")

    if outcome in ("auto-close-strikes", "auto-close-duplicate"):
        auto_close = True
        labels.append(outcome)
        if outcome == "auto-close-duplicate" and comment is None:
            comment = (
                "Thanks for the flag. This claim has already been reviewed, and further "
                "reports that do not cite a source from our trusted list (USB-IF, the "
                "manufacturer support pages the guides use, or a recognized lab) are "
                "closed as duplicates. If you have a link from one of those sources "
                "that contradicts the page, please open a new flag and include that "
                "URL so it can be prioritized."
            )
    elif outcome:
        labels.append(outcome)

    caps = cfg.get("existing_caps") or {}
    min_age = int(caps.get("flagger_min_account_age_days_for_autohide") or 30)
    eligible_to_hide = (
        not auto_close
        and outcome not in ("logged-only",)
        and not is_hearsay
        and tier != "too_new"
        and (age_days is None or age_days >= min_age)
    )

    if trusted and eligible_to_hide:
        # Trusted-source flags skip the 3/2/1 caps. Bounded only by the
        # separate trusted-source ceiling, plus too_new, strikes, and hearsay.
        ceiling = int(cfg["trusted_source_flags"]["auto_hide_ceiling_per_24h_sitewide"])
        used = trusted_hides_in_window(log, now)
        if used >= ceiling:
            cap_blocked = "trusted_ceiling"
            reasons.append(f"trusted_ceiling={used}/{ceiling}")
        else:
            auto_hide = True
            reasons.append("trusted_autohide")
    elif (not trusted) and eligible_to_hide:
        # Non-trusted flags keep the 3/2/1 caps. Current rules still do not
        # auto-hide a sourceless or untrusted flag (verified claims never;
        # others stay in review). If a hide were otherwise allowed, these caps
        # would block it.
        blocked = existing_caps_block(log, now, cfg, page=page, account=account)
        if blocked:
            cap_blocked = blocked
            reasons.append(blocked)
        reasons.append("nontrusted_no_autohide")

    if is_hearsay:
        auto_hide = False
        reasons.append("hearsay_never_auto_hidden")

    if tier == "too_new":
        auto_hide = False

    if age_days is not None and age_days < min_age:
        auto_hide = False
        if "too_new_blocks_autohide" not in reasons:
            reasons.append("age_below_autohide_floor")

    return {
        "claim_id": claim_id,
        "page": page,
        "account": account,
        "url": url,
        "trusted": trusted,
        "is_verified": is_verified,
        "is_hearsay": is_hearsay,
        "tier": tier,
        "account_age_days": age_days,
        "strikes_already": strikes,
        "labels": labels,
        "outcome": outcome,
        "auto_hide": auto_hide,
        "auto_close": auto_close,
        "comment": comment,
        "reasons": reasons,
        "cap_blocked": cap_blocked,
        "at": now.isoformat(),
    }


def apply(
    event: dict,
    *,
    persist: bool,
    now: datetime | None = None,
    root: Path | None = None,
) -> dict:
    root = root or ROOT
    paths = layout(root)
    cfg = load_json(paths["config"])
    sources = load_json(paths["sources"])
    verified = load_json(paths["verified"])
    claims = load_json(paths["claims"]) if paths["claims"].exists() else {"claims": []}
    log = load_json(paths["log"])
    hidden = load_json(paths["hidden"]) if paths["hidden"].exists() else {
        "as_of": "2026-11-27",
        "timezone": "America/New_York",
        "note": "Claims currently hidden from the live guides. Hearsay is never auto-hidden.",
        "claims": [],
    }
    now = now or datetime.now(ET)
    decision = decide(event, cfg, sources, verified, log, now, claims=claims)
    record = {
        "claim_id": decision["claim_id"],
        "page": decision["page"],
        "account": decision["account"],
        "url": decision["url"],
        "trusted": decision["trusted"],
        "is_verified": decision["is_verified"],
        "is_hearsay": decision["is_hearsay"],
        "tier": decision["tier"],
        "labels": decision["labels"],
        "outcome": decision["outcome"],
        "auto_hide": decision["auto_hide"],
        "auto_close": decision["auto_close"],
        "review_result": event.get("review_result"),
        "issue": event.get("issue"),
        "at": decision["at"],
        "reasons": decision["reasons"],
    }
    if persist:
        log.setdefault("flags", []).append(record)
        if decision["auto_hide"]:
            log.setdefault("trusted_source_auto_hides", []).append(
                {
                    "claim_id": decision["claim_id"],
                    "page": decision["page"],
                    "at": decision["at"],
                    "account": decision["account"],
                }
            )
            ids = {c["id"] for c in hidden.setdefault("claims", [])}
            if decision["claim_id"] and decision["claim_id"] not in ids:
                hidden["claims"].append(
                    {
                        "id": decision["claim_id"],
                        "page": decision["page"],
                        "hidden_on": now.date().isoformat(),
                        "timezone": "America/New_York",
                        "reason": "trusted_source_auto_hide",
                    }
                )
        save_json(paths["log"], log)
        save_json(paths["hidden"], hidden)
    return decision


def main() -> None:
    parser = argparse.ArgumentParser(description="Apply flag rules to one JSON event or GitHub issue.")
    parser.add_argument("--event", help="Path to a JSON flag event, or - for stdin.")
    parser.add_argument("--issue-file", help="Path to a GitHub issue object (JSON).")
    parser.add_argument("--github-user-file", help="Path to a GitHub users API profile (JSON).")
    parser.add_argument("--persist", action="store_true", help="Write the decision into the flag log.")
    parser.add_argument("--out", help="Optional path to write the decision JSON.")
    parser.add_argument("--root", type=Path, help="Repo or working-copy root (defaults to this script's directory).")
    parser.add_argument("--now", help="ISO timestamp for a deterministic run.")
    args = parser.parse_args()
    root = Path(args.root).resolve() if args.root else ROOT
    now = parse_time(args.now) if args.now else None
    github_user = None
    if args.github_user_file:
        github_user = load_json(Path(args.github_user_file))

    if args.issue_file:
        issue = load_json(Path(args.issue_file))
        if not issue_has_flag_label(issue):
            decision = {
                "claim_id": "",
                "page": None,
                "account": ((issue.get("user") or {}).get("login")),
                "url": None,
                "trusted": False,
                "is_verified": False,
                "is_hearsay": False,
                "tier": None,
                "account_age_days": None,
                "strikes_already": 0,
                "labels": [],
                "outcome": None,
                "auto_hide": False,
                "auto_close": False,
                "comment": None,
                "reasons": ["ignored_non_flag_issue"],
                "cap_blocked": None,
                "skipped": True,
                "skip_reason": "not_a_flag_issue",
                "at": (now or datetime.now(ET)).isoformat(),
            }
            text = json.dumps(decision, indent=2)
            print(text)
            if args.out:
                Path(args.out).write_text(text + "\n", encoding="utf-8")
            return
        claims_path = first_existing(root, "claims.json", "site/claims.json")
        claims = load_json(claims_path)
        event = event_from_issue(issue, github_user, claims)
    elif args.event:
        if args.event == "-":
            event = json.load(sys.stdin)
        else:
            event = load_json(Path(args.event))
        if github_user and not event.get("github_user"):
            event["github_user"] = github_user
    else:
        parser.error("Provide --event or --issue-file.")

    if not event.get("claim_id"):
        decision = {
            "claim_id": "",
            "page": event.get("page"),
            "account": event.get("account"),
            "url": event.get("url"),
            "trusted": False,
            "is_verified": False,
            "is_hearsay": False,
            "tier": account_tier(event.get("github_user"), now or datetime.now(ET), load_json(layout(root)["config"])),
            "account_age_days": None,
            "strikes_already": 0,
            "labels": ["needs-review"],
            "outcome": "needs-review",
            "auto_hide": False,
            "auto_close": False,
            "comment": (
                "Thanks for the flag. The claim id could not be read from the form, "
                "so nothing was hidden. Please open a new flag and include a claim id "
                "from the page (for example slow-01) or from claims.json."
            ),
            "reasons": ["missing_claim_id"],
            "cap_blocked": None,
            "at": (now or datetime.now(ET)).isoformat(),
        }
    else:
        decision = apply(event, persist=args.persist, now=now, root=root)

    text = json.dumps(decision, indent=2)
    print(text)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
