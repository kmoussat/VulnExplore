"""Read affected products and version bounds out of a CVE description.

Not a statistical model and not a language model: patterns for the common ways descriptions state versions ("before 3.8.0", "5.0
through 5.4", "versions 2.1 and earlier") plus a dictionary of product names that NVD has used in its own CPE data. Everything it
returns is text that is literally in the description, so nothing can be invented, and it is published as "extracted, unverified".

Result item: {"product": "chrome", "vendor": "google", "op": "lt"|"le"|"ge"|"gt"|"eq", "version": "159.0.8154.58"} one per bound, with
`from`/`to` bounds of a range emitted as two items.
"""
import re
from collections import Counter

GENERIC = {"server", "agent", "client", "manager", "web", "cms", "framework", "system", "service", "portal", "api", "app", "core", "plugin",
           "extension", "login", "admin", "management", "platform", "engine", "tool", "tools", "suite", "software", "application", "product",
           "library", "module", "driver", "firmware", "browser", "player", "editor", "gateway", "controller", "console", "interface", "linux", "windows"}
VER = r"v?(\d+(?:\.\d+){0,6}(?:[-_]?(?:rc|beta|alpha|b|p|sp|build)?\d+)?[a-z]?)"
V = rf"(?:versions?\s+|v\.?\s*|release\s+|builds?\s+)?{VER}"
RANGE_WORDS = r"(?:to|through|thru|-|and|until)"

PATTERNS = [
    # from A (up to but not including | before | prior to) B   -> ge A, lt B
    (re.compile(rf"\bfrom\s+{V}\s*(?:,\s*)?(?:up\s+to\s+(?:but\s+)?not\s+including|before|prior\s+to|earlier\s+than)\s+{V}", re.I), ("ge", "lt")),
    # from A (up to and including | through | to) B           -> ge A, le B
    (re.compile(rf"\bfrom\s+{V}\s*(?:,\s*)?(?:up\s+to\s+and\s+including|up\s+to|through|thru|to|until)\s+{V}", re.I), ("ge", "le")),
    # versions A through B / A to B / between A and B
    (re.compile(rf"\bversions?\s+{VER}\s+(?:through|thru|to|-)\s+{V}", re.I), ("ge", "le")),
    (re.compile(rf"\bbetween\s+(?:versions?\s+)?{VER}\s+and\s+{V}", re.I), ("ge", "le")),
    # A through B / A to B stated right after the product name (the "versions" word is often missing)
    (re.compile(rf"\b{VER}\s+(?:through|thru|to)\s+{V}(?=[\s,.;)]|$)", re.I), ("ge", "le")),
    # fixed in A / resolved in A / upgrade to A / update to A / migrate to A: everything before A is affected
    (re.compile(rf"\b(?:fixed|fixes|patched|resolved|addressed|remediated|corrected|mitigated)\s+(?:in|by|with)\s+(?:\w+\s+){{0,3}}?{V}", re.I), ("lt",)),
    (re.compile(rf"\b(?:upgrad(?:e|ing)|updat(?:e|ing)|migrat(?:e|ing))\s+to\s+(?:\w+\s+){{0,3}}?{V}", re.I), ("lt",)),
    # before / prior to / earlier than / below / older than A
    (re.compile(rf"\b(?:before|prior\s+to|earlier\s+than|older\s+than|below|under)\s+{V}", re.I), ("lt",)),
    # up to (and including) A / through A / thru A
    (re.compile(rf"\b(?:up\s+to\s+and\s+including|up\s+to|through|thru|until)\s+{V}", re.I), ("le",)),
    # A and earlier / A and prior / A and below / A or earlier
    (re.compile(rf"\b{VER}\s*(?:and|or)\s+(?:earlier|prior|below|before|older|lower)", re.I), ("le",)),
    # A and later / A and above / A or later
    (re.compile(rf"\b{VER}\s*(?:and|or)\s+(?:later|above|newer|higher)", re.I), ("ge",)),
    # version A  (a single stated version)
    (re.compile(rf"\bversions?\s+{VER}(?!\s*(?:and|or)\s+(?:earlier|prior|below|before|older|later|above))", re.I), ("eq",)),
]
EQ_AFTER_PRODUCT = re.compile(rf"^\s*(?:version\s+)?{VER}\b", re.I)


def norm_name(s: str) -> str:
    return re.sub(r"[\s_\-]+", " ", s.lower()).strip()


def build_dictionary(cpe_by_cve: dict[str, list[dict]], min_cves: int = 3) -> dict[str, dict]:
    """normalized product name -> {vendor, product, n}, from NVD's own CPE data. Generic one-word names are left out."""
    n_prod, vend = Counter(), {}
    for rows in cpe_by_cve.values():
        for p in {(c["v"], c["p"]) for c in rows}:
            n_prod[p] += 1
            vend.setdefault(p[1], Counter())[p[0]] += 1
    names: dict[str, dict] = {}
    for (v, p), n in n_prod.items():
        if n < min_cves:
            continue
        name = norm_name(p)
        if len(name) < 4 or (name in GENERIC) or name.isdigit():
            continue
        cur = names.get(name)
        if cur is None or n > cur["n"]:
            names[name] = {"vendor": vend[p].most_common(1)[0][0], "product": p, "n": sum(vend[p].values())}
    return names


def learn_precision(dictionary: dict[str, dict], cves: list[tuple[str, set]], min_mentions: int = 5, min_precision: float = 0.6) -> dict[str, dict]:
    """Keep only names that, when they appear in a description, really are an affected product of that CVE.

    cves: (description, set of normalized product names NVD lists for it). A name like "access" or "services" is in NVD's product list
    but is mostly ordinary English; its measured precision is low and it is dropped. Rare multi-word names, which cannot be measured
    yet are unlikely to occur by chance, are kept.
    """
    mentions, hits = Counter(), Counter()
    for desc, gold in cves:
        text = re.sub(r"\s+", " ", desc)[:3000]
        for name in {norm_name(text[s:e]) for s, e, _ in _find_products(text, dictionary)}:
            mentions[name] += 1
            hits[name] += name in gold
    kept = {}
    for name, entry in dictionary.items():
        m = mentions[name]
        prec = hits[name] / m if m else None
        if (m >= min_mentions and prec >= min_precision) or (m < min_mentions and len(name.split()) >= 2 and len(name) >= 8):
            kept[name] = {**entry, "precision": None if prec is None else round(prec, 3), "mentions": m}
    return kept


def _find_products(text: str, dictionary: dict[str, dict], max_words: int = 6):
    """Mentions of dictionary products: (start, end, entry). Longest match wins at each position."""
    low = text.lower()
    words = [(m.start(), m.end(), norm_name(m.group())) for m in re.finditer(r"[a-z0-9][a-z0-9.+]*", low)]
    out, i = [], 0
    while i < len(words):
        hit = None
        for k in range(min(max_words, len(words) - i), 0, -1):
            cand = " ".join(w[2] for w in words[i:i + k])
            if cand in dictionary:
                hit = (words[i][0], words[i + k - 1][1], dictionary[cand])
                i += k
                break
        if hit:
            out.append(hit)
        else:
            i += 1
    return out


def _clean(v: str) -> str:
    return v.strip().rstrip(".").lower()


def extract(desc: str, dictionary: dict[str, dict], max_items: int = 12) -> list[dict]:
    text = re.sub(r"\s+", " ", re.sub(r"&nbsp;|<[^>]{0,80}>", " ", desc))[:3000]
    products = _find_products(text, dictionary)
    if not products:
        return []
    found = []  # (position, op, version)
    claimed: list[tuple[int, int]] = []
    for pat, ops in PATTERNS:
        for m in pat.finditer(text):
            if any(s <= m.start() < e for s, e in claimed):
                continue  # already covered by a more specific pattern
            vers = [g for g in m.groups() if g]
            if len(vers) != len(ops):
                continue
            claimed.append((m.start(), m.end()))
            for op, v in zip(ops, vers):
                found.append((m.start(), op, _clean(v)))
    # "<product> 5.0" with no other wording
    for s, e, entry in products:
        m = EQ_AFTER_PRODUCT.match(text[e:e + 40])
        if not m:
            continue
        vpos = e + m.start(1)
        if any(cs <= vpos < ce for cs, ce in claimed):
            continue  # that number is already part of a phrase such as "5.0 and earlier"
        if "." not in m.group(1) and "version" not in m.group(0).lower():
            continue  # a bare "3" after a product name is a release series, not a version
        found.append((e, "eq", _clean(m.group(1))))
        claimed.append((e, e + m.end()))
    out, seen = [], set()
    for pos, op, ver in sorted(found):
        if not re.search(r"\d", ver) or len(ver) > 40:
            continue
        # nearest product mention to the left of the phrase; if none, the nearest to the right (e.g. "Before 2.3, product X ...")
        left = [p for p in products if p[1] <= pos + 1]
        prod = max(left, key=lambda p: p[1]) if left else min(products, key=lambda p: p[0])
        if left and pos - prod[1] > 140:
            continue  # too far away to be the subject of this version phrase
        key = (prod[2]["product"], op, ver)
        if key in seen:
            continue
        seen.add(key)
        out.append({"vendor": prod[2]["vendor"], "product": prod[2]["product"], "op": op, "version": ver})
        if len(out) >= max_items:
            break
    return out
