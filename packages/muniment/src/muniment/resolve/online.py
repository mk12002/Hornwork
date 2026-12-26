"""The few public services ``--online`` asks. Nothing here runs without that option.

==================  =======================================  =========================
Service             Question                                 What it receives
==================  =======================================  =========================
api.osv.dev         known vulnerabilities of a dependency    package names, versions
www.cisa.gov        the catalog of exploited CVEs            nothing but the request
api.first.org       EPSS, the chance of exploitation         CVE numbers
huggingface.co      the model card and configuration         names of public models
==================  =======================================  =========================

No source code, file name, or project name is sent. A service that does not answer is
reported, because "no answer" must not look like "no problem".
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

OSV = "https://api.osv.dev/v1"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"
HUB = "https://huggingface.co"
_TIMEOUT = 20.0
_MAX_BYTES = 8 * 1024 * 1024
_REPO = re.compile(r"(?:\w[\w.\-]*/)?\w[\w.\-]*")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


class Online:
    """Asks the services and remembers which did not answer."""

    def __init__(self) -> None:
        self.problems: list[str] = []

    def _fetch(self, url: str, *, body: Any = None, params: Any = None) -> Any:
        """The response, or ``None`` with a note in ``problems``."""
        host = url.split("/")[2]
        try:
            import httpx
        except ImportError:
            self._problem('online lookups need the httpx package (pip install "muniment[osv]")')
            return None
        try:
            if body is not None:
                response = httpx.post(url, json=body, timeout=_TIMEOUT)
            else:
                response = httpx.get(url, params=params, timeout=_TIMEOUT, follow_redirects=True)
            response.raise_for_status()
        except (httpx.HTTPError, httpx.InvalidURL) as exc:
            self._problem(f"{host} did not answer ({type(exc).__name__})")
            return None
        if len(response.content) > _MAX_BYTES:
            self._problem(f"{host} sent more than expected")
            return None
        return response

    def _json(self, url: str, **how: Any) -> dict:
        response = self._fetch(url, **how)
        if response is None:
            return {}
        try:
            data = response.json()
        except (ValueError, RecursionError):
            data = None
        if not isinstance(data, dict):
            self._problem(f"{url.split('/')[2]} sent an answer that is not JSON")
            return {}
        return data

    def _problem(self, text: str) -> None:
        if text not in self.problems:
            self.problems.append(text)

    def advisories(self, packages: list[tuple[str, str, str]]) -> list[list[dict]]:
        """For each (ecosystem, name, version), the full OSV records."""
        found: list[list[str]] = []
        for start in range(0, len(packages), 500):
            part = packages[start : start + 500]
            queries = [
                {"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in part
            ]
            results = self._json(f"{OSV}/querybatch", body={"queries": queries}).get("results", [])
            padded: list[dict[str, Any] | None] = [*results, *({} for _ in part)]
            for result in padded[: len(part)]:
                found.append([str(v.get("id", "")) for v in (result or {}).get("vulns") or []])
        # The batch answer holds ids only: severity and CVE number need a request each.
        wanted = sorted({i for ids in found for i in ids if re.fullmatch(r"[\w.\-:]+", i)})
        with ThreadPoolExecutor(8) as pool:
            records = pool.map(lambda i: self._json(f"{OSV}/vulns/{i}"), wanted)
            known = dict(zip(wanted, records, strict=True))
        return [[known.get(i) or {"id": i} for i in ids if i] for ids in found]

    def exploited(self) -> dict[str, str]:
        """CVE number to the day CISA listed it as exploited in the wild."""
        entries = self._json(KEV).get("vulnerabilities", [])
        return {str(e.get("cveID")): str(e.get("dateAdded")) for e in entries}

    def epss(self, cves: Iterable[str]) -> dict[str, float]:
        """CVE number to the chance, 0 to 1, that it is exploited in the next 30 days."""
        wanted, scores = sorted({c for c in cves if _CVE.fullmatch(c)}), {}
        for start in range(0, len(wanted), 80):
            params = {"cve": ",".join(wanted[start : start + 80])}
            for row in self._json(EPSS, params=params).get("data", []):
                try:
                    scores[str(row["cve"])] = min(max(float(row["epss"]), 0.0), 1.0)
                except (KeyError, TypeError, ValueError):
                    continue
        return scores

    def model(self, repo: str, revision: str | None) -> tuple[dict, str]:
        """The Hub's record of a public model, and its model card."""
        if not _REPO.fullmatch(repo):
            return {}, ""
        suffix = f"/revision/{revision}" if revision and re.fullmatch(r"[\w.\-]+", revision) else ""
        record = self._json(f"{HUB}/api/models/{repo}{suffix}")
        sha = str(record.get("sha", ""))
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            return record, ""
        card = self._fetch(f"{HUB}/{repo}/raw/{sha}/README.md")
        return record, card.text if card is not None else ""
