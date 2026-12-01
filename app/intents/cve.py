"""CVE_LOOKUP_CVSS: the CVSS score and severity of one CVE, from NVD (primary v3.1 first), Shodan CVEDB as a labelled fallback."""
from __future__ import annotations

from typing import Any

from app.ids import extract_cve_ids
from app.intents.common import first, free_text, ok, soft
from app.sources.base import NOT_FOUND
from app.sources.nvd import NVD_PAGE, select_cvss, severity_from_score


async def lookup(svc, params: dict[str, Any], *, deadline: float) -> dict[str, Any]:
    """`svc` is the TriageService (its NVD + CVEDB clients and caches are reused); `deadline` is on svc's monotonic clock."""
    ids = extract_cve_ids(" ".join(x for x in (first(params, "cve_id", "cve", "id"), free_text(params)) if x))
    if not ids:
        return soft("no_cve_identified", "No CVE identifier was found in the request, so no CVSS score is given. Supply cve_id (for example CVE-2021-44228).",
                    cvss_score=None, cve_id=None)
    cve = ids[0]
    nvd, fb = await svc._cvss_sources(cve, deadline)
    nd = nvd.data if nvd.usable else None
    sel = select_cvss(nd) if nd else None
    fbd = fb.data if fb is not None and fb.usable else None
    if sel:
        score, basis, version = sel["score"], "NVD primary CVSS v3.1" if sel["authoritative"] and sel["version"] == "3.1" else \
            f"NVD CVSS v{sel['version']}" + ("" if sel["authoritative"] else " (secondary source, provisional)"), sel["version"]
        conf = 0.95 if sel["authoritative"] else 0.7
        severity = sel["severity"] or severity_from_score(score)
        vector = sel["vector"]
    elif fbd and fbd.get("cvss_v3") is not None:
        score, basis, version, conf, vector = fbd["cvss_v3"], "Shodan CVEDB CVSS v3 (NVD was unavailable)", "3", 0.7, None
        severity = severity_from_score(score)
    else:
        if nvd.status == NOT_FOUND:
            return soft("not_found", f"{cve} was not found in NVD, so no CVSS score is given.", cvss_score=None, cve_id=cve)
        return soft("unavailable", f"No CVSS score for {cve} could be retrieved right now (NVD: {nvd.status}), so none is given rather than a guess.",
                    cvss_score=None, cve_id=cve)
    desc = (nd or {}).get("description") or (fbd or {}).get("summary")
    published = (nd or {}).get("published") or (fbd or {}).get("published")
    answer = f"{cve} has a CVSS base score of {score} ({(severity or 'unrated').upper()}); basis: {basis}."
    if desc:
        answer += " " + desc[:300].strip()
    return ok(answer, conf, cve_id=cve, cvss_score=score, cvss_base_score=score, severity=(severity or "").upper() or None, cvss_version=version,
              cvss_vector=vector, description=desc, published=published, references=[NVD_PAGE.format(cve=cve)], basis=basis)
