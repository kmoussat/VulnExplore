"""Polite, bounded HTTPS downloads with a small on-disk cache."""
import hashlib
import json
import pathlib
import time
import urllib.error
import urllib.request
import datetime as dt

from .errors import FetchError

USER_AGENT = "VulnExplore-pipeline/0.1 (open-source vulnerability data pipeline)"
MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024


def _download(url: str, timeout: int, delays: tuple[float, ...]) -> tuple[bytes, dict]:
    if not url.startswith("https://"):
        raise FetchError(f"refusing non-HTTPS url: {url}")
    last: Exception | None = None
    attempts = len(delays) + 1
    for attempt in range(1, attempts + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read(MAX_DOWNLOAD_BYTES + 1)
                if len(body) > MAX_DOWNLOAD_BYTES:
                    raise FetchError(f"download exceeds {MAX_DOWNLOAD_BYTES} bytes: {url}")
                meta = {"final_url": resp.geturl(), "last_modified": resp.headers.get("Last-Modified"), "etag": resp.headers.get("ETag")}
                return body, meta
        except FetchError:
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last = exc
            if attempt < attempts:
                time.sleep(delays[attempt - 1])
    raise FetchError(f"could not download {url}: {last}")


def fetch_cached(name: str, url: str, cache_dir: pathlib.Path, offline: bool, timeout: int = 120, retry_delays: tuple[float, ...] = (2, 4)) -> tuple[bytes, dict]:
    """Download `url` (or read the cached copy when offline). Returns (bytes, meta)."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    data_path = cache_dir / name
    meta_path = cache_dir / (name + ".meta.json")
    if offline:
        if not data_path.exists() or not meta_path.exists():
            raise FetchError(f"offline mode but no cached copy of {name} in {cache_dir}")
        return data_path.read_bytes(), json.loads(meta_path.read_text())
    body, meta = _download(url, timeout, retry_delays)
    meta.update({"url": url, "fetched_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "sha256": hashlib.sha256(body).hexdigest()})
    data_path.write_bytes(body)
    meta_path.write_text(json.dumps(meta, indent=1, sort_keys=True))
    return body, meta
