#!/usr/bin/env python3
"""
Three competing miner converter implementations for SupplierSheet (v4):
  1. NAIVE_MINER_CODE: Hardcoded converter written for Supplier #1 (breaks on #2, #3, hidden sheets & shuffles)
  2. PARTIAL_MINER_CODE: Auto-delimiter & naive cell regex, ignores PER_BOX vs PER_UNIT basis & GBP
  3. STRONG_MINER_CODE: Column-order invariant schema-inferring converter:
       * Fixed header SKU matching (never confuses "Bezeichnung / Artikel" or "Artikel / Description" with SKU!)
       * Supports EUR (€), USD ($), GBP (£), European/US decimal formats, thousands separators
       * Handles PER_BOX / PER_UNIT basis, pack qty extraction, junk/discontinued rows
"""

NAIVE_MINER_CODE = r'''
import csv, io, re

def convert(raw_text: str) -> list:
    out = []
    reader = csv.reader(io.StringIO(raw_text), delimiter=";")
    for row in reader:
        if len(row) < 4:
            continue
        sku = row[0].strip()
        if not re.match(r"^[A-Z]{2,4}-\d{3,6}$", sku):
            continue
        pack_m = re.search(r"(\d+)", row[2])
        pack_qty = int(pack_m.group(1)) if pack_m else 1
        price_str = row[3].replace("EUR", "").replace(",", ".").strip()
        pack_price = float(price_str)
        out.append({
            "sku": sku,
            "unit_price": round(pack_price / pack_qty, 4),
            "pack_qty": pack_qty,
            "pack_price": round(pack_price, 2),
            "currency": "EUR",
        })
    return out
'''

PARTIAL_MINER_CODE = r'''
import csv, io, re

def _parse_num(s: str) -> float:
    s = re.sub(r"[^0-9.,]", "", s)
    if not s:
        return 0.0
    if "," in s and "." in s:
        s = s.replace(",", "")
    elif "," in s and len(s.split(",")[-1]) == 2:
        s = s.replace(",", ".")
    return float(s)

def convert(raw_text: str) -> list:
    delim = "\t" if raw_text.count("\t") > raw_text.count(",") and raw_text.count("\t") > raw_text.count(";") else (";" if raw_text.count(";") > raw_text.count(",") else ",")
    rows = list(csv.reader(io.StringIO(raw_text), delimiter=delim))
    out = []
    for row in rows:
        sku = None
        price = None
        pack_qty = 1
        currency = "EUR" if "EUR" in raw_text else "USD"
        for cell in row:
            c = cell.strip()
            if re.fullmatch(r"[A-Z]{2,4}-[A-Z0-9]{3,6}", c):
                sku = c
            elif re.search(r"(\$|EUR|\d+[.,]\d{2})", c) and not re.search(r"(ml|kg|%|box|pcs|pack|tray)", c, re.I):
                val = _parse_num(c)
                if val > 0:
                    price = val
            elif re.search(r"(pcs|btls|box|pack|carton|ea|units|tray|x\d+)", c, re.I):
                m = re.search(r"(\d+)", c)
                if m:
                    pack_qty = int(m.group(1))
        if sku and price and price > 0:
            out.append({
                "sku": sku,
                "unit_price": round(price, 4),
                "pack_qty": pack_qty,
                "pack_price": round(price * pack_qty, 2),
                "currency": currency,
            })
    return out
'''

STRONG_MINER_CODE = r'''
import csv, io, re

SKU_RE = re.compile(r"^[A-Z]{2,5}(?:-[A-Z0-9]{2,8}|[0-9]{3,8})$")
# Explicit SKU header tokens — never match bare "artikel" or description columns!
HEADER_SKU_HINTS = (
    "sku", "art.nr", "art nr", "art-nr", "artikelnummer", "art#",
    "part #", "part no", "item #", "item no", "item_id",
    "catalog ref", "ref code", "product code", "sku code",
)
HEADER_SKU_EXACT = ("code", "ref", "id")
HEADER_DESC_EXCLUDE = ("bezeichnung", "description", "title", "name")
HEADER_PRICE_HINTS = ("price", "preis", "dealer unit", "cost", "netto", "amount", "list rate", "rate")
HEADER_PRICE_EXCLUDE = ("rrp", "msrp", "uvp", "srp", "recommended")
HEADER_PACK_HINTS = ("vpe", "pack", "case qty", "packaging", "qty", "uom", "master carton", "units/box", "pack spec")
HEADER_BASIS_HINTS = ("basis", "price basis", "pricing basis", "pricing unit")
HEADER_CURR_HINTS = ("currency", "curr", "ccy")
KNOWN_CURRENCIES = ("EUR", "USD", "GBP", "CHF", "SEK", "NOK", "DKK", "PLN", "CAD", "AUD", "JPY")

def _detect_delimiter(text: str) -> str:
    counts = {d: text.count(d) for d in ("\t", ";", "|", ",")}
    return max(counts, key=counts.get)

def _is_sku_header(cell: str) -> bool:
    if any(ex in cell for ex in HEADER_DESC_EXCLUDE):
        return False
    if cell in HEADER_SKU_EXACT:
        return True
    return any(h in cell for h in HEADER_SKU_HINTS)

def _detect_currency_token(text: str):
    up = text.upper()
    if "€" in text or re.search(r"\bEUR\b", up):
        return "EUR"
    if "£" in text or re.search(r"\bGBP\b", up):
        return "GBP"
    if re.search(r"\bCHF\b", up) or "FR." in up:
        return "CHF"
    for code in ("SEK", "NOK", "DKK", "PLN", "CAD", "AUD", "JPY"):
        if re.search(r"\b" + code + r"\b", up):
            return code
    if "$" in text or re.search(r"\bUSD\b", up):
        return "USD"
    return None

def _parse_money(s: str, eu_thousands_dot: bool = False):
    raw = s.strip()
    if not raw or "%" in raw:
        return None
    curr = _detect_currency_token(raw)
    cleaned = re.sub(r"[^0-9.,]", "", raw)
    if not cleaned or not any(ch.isdigit() for ch in cleaned):
        return None
    if "," in cleaned and "." in cleaned:
        if cleaned.rfind(",") > cleaned.rfind("."):
            cleaned = cleaned.replace(".", "").replace(",", ".")
        else:
            cleaned = cleaned.replace(",", "")
    elif "," in cleaned:
        parts = cleaned.split(",")
        if len(parts[-1]) in (1, 2):
            cleaned = "".join(parts[:-1]) + "." + parts[-1]
        else:
            cleaned = cleaned.replace(",", "")
    elif "." in cleaned and eu_thousands_dot:
        parts = cleaned.split(".")
        if len(parts[-1]) == 3 and all(p.isdigit() for p in parts):
            cleaned = "".join(parts)
    try:
        val = float(cleaned)
    except ValueError:
        return None
    return val, curr

def _parse_pack_qty(s: str) -> int:
    c = s.strip()
    if not c:
        return 1
    m = re.search(r"\((\d+)\s*(?:pcs|ea|units|btls)?\)", c, re.I)
    if m:
        return int(m.group(1))
    m = re.search(r"(?:box|case|pack|carton|set|tray)\s+of\s+(\d+)", c, re.I)
    if m:
        return int(m.group(1))
    m = re.search(r"(\d+)\s*(?:x\s*\d|pcs|btls|units|ea|-pack|/carton|/tray|/box|/case|/pack)", c, re.I)
    if m:
        return int(m.group(1))
    if re.fullmatch(r"\d+", c):
        return int(c)
    return 1

def _score_price_header(cell: str) -> int:
    if "basis" in cell or not any(h in cell for h in HEADER_PRICE_HINTS):
        return -1
    score = 10
    if any(k in cell for k in ("net", "netto", "dealer", "wholesale", "cost")):
        score += 20
    if any(ex in cell for ex in HEADER_PRICE_EXCLUDE):
        score -= 15
    return score

def convert(raw_text: str) -> list:
    delim = _detect_delimiter(raw_text)
    rows = list(csv.reader(io.StringIO(raw_text), delimiter=delim))
    if not rows:
        return []

    global_curr = _detect_currency_token(raw_text) or "USD"
    global_per_unit = bool(re.search(r"per\s+(?:each|single\s+unit|unit)", raw_text, re.I))

    header_idx = -1
    col_map = {}
    for idx, row in enumerate(rows):
        lowered = [c.strip().lower() for c in row]
        found = {}
        best_price_score = -1
        for ci, cell in enumerate(lowered):
            if not cell:
                continue
            if "sku" not in found and _is_sku_header(cell):
                found["sku"] = ci
            if "basis" not in found and any(h in cell for h in HEADER_BASIS_HINTS):
                found["basis"] = ci
            if "currency" not in found and any(h in cell for h in HEADER_CURR_HINTS):
                found["currency"] = ci
            if "pack" not in found and any(h in cell for h in HEADER_PACK_HINTS) and not any(p in cell for p in ("price", "preis", "cost", "rate")):
                found["pack"] = ci
            p_score = _score_price_header(cell)
            if p_score > best_price_score:
                best_price_score = p_score
                found["price"] = ci
        if "sku" in found and "price" in found:
            header_idx = idx
            col_map = found
            break

    if header_idx < 0:
        return []

    header_price_label = rows[header_idx][col_map["price"]].strip().lower()
    header_curr = _detect_currency_token(rows[header_idx][col_map["price"]])
    header_says_pack_price = any(k in header_price_label for k in ("vpe", "pack", "case", "box", "carton"))
    header_says_unit_price = any(k in header_price_label for k in ("unit", "each", "ea"))
    if header_says_pack_price and header_says_unit_price:
        # Reject genuinely ambiguous headers like "Each Case Price" unless a basis column clarifies it
        if "basis" not in col_map:
            return []

    # Infer European thousands-dot convention from column values (e.g. comma decimals or EUR/CHF/SEK with 1.250)
    price_col_samples = [
        r[col_map["price"]].strip()
        for r in rows[header_idx + 1:]
        if len(r) > col_map["price"] and r[col_map["price"]].strip()
    ]
    has_comma_dec = any(re.search(r",\d{1,2}\b", s) for s in price_col_samples)
    has_dot_dec = any(re.search(r"\.\d{1,2}(?:\D|$)", s) for s in price_col_samples)
    eu_thousands_dot = has_comma_dec or ((header_curr or global_curr) in ("EUR", "CHF", "SEK", "NOK", "DKK") and not has_dot_dec)

    results = []
    seen_skus = set()
    for row in rows[header_idx + 1:]:
        if len(row) <= max(col_map.values()):
            continue
        sku = row[col_map["sku"]].strip()
        if not SKU_RE.fullmatch(sku) or sku in seen_skus:
            continue

        row_joined = " ".join(row).upper()
        if "DISCONTINUED" in row_joined:
            continue

        parsed_money = _parse_money(row[col_map["price"]], eu_thousands_dot=eu_thousands_dot)
        if not parsed_money:
            continue
        raw_price, cell_curr = parsed_money
        if raw_price <= 0:
            continue

        pack_qty = _parse_pack_qty(row[col_map["pack"]]) if "pack" in col_map else 1
        if pack_qty <= 0:
            pack_qty = 1

        curr = cell_curr or header_curr
        if not curr and "currency" in col_map:
            cc = row[col_map["currency"]].strip().upper()
            if cc in KNOWN_CURRENCIES:
                curr = cc
        if not curr:
            curr = global_curr

        is_pack_price = header_says_pack_price
        if "basis" in col_map:
            b = row[col_map["basis"]].strip().upper()
            if "BOX" in b or "PACK" in b or "CASE" in b:
                is_pack_price = True
            elif "UNIT" in b or "EACH" in b:
                is_pack_price = False
        elif header_says_unit_price or global_per_unit:
            is_pack_price = False

        if is_pack_price:
            pack_price = round(raw_price, 4)
            unit_price = round(raw_price / pack_qty, 4)
        else:
            unit_price = round(raw_price, 4)
            pack_price = round(raw_price * pack_qty, 4)

        seen_skus.add(sku)
        results.append({
            "sku": sku,
            "unit_price": unit_price,
            "pack_qty": pack_qty,
            "pack_price": pack_price,
            "currency": curr,
        })

    return results
'''
