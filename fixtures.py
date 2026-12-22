#!/usr/bin/env python3
"""
PUBLIC sample supplier price-list sheets ONLY (visible to miners for local development).
Private validator holdout sheets are NEVER stored in this file or in the public repository:
validators load them from an external private directory (`SUPPLIERSHEET_HOLDOUT_DIR`).
"""
import csv
import io
import json
import random
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"

PUBLIC_DELIMS = {
    "supplier_1_fmcg_eu.csv": ";",
    "supplier_2_autoparts_us.csv": ",",
    "supplier_3_electrical_tsv.tsv": "\t",
}


def write_public_fixtures():
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    s1_raw = [
        ["CONFIDENTIAL WHOLESALE PRICE LIST — BEVERAGE DISTRO EU", "", "", "", ""],
        ["Valid from: 2026-12-01", "Currency: EUR", "", "", ""],
        ["", "", "", "", ""],
        ["Art.Nr.", "Bezeichnung / Artikel", "VPE (Pack)", "Netto Preis / VPE", "MwSt"],
        ["BEV-1001", "Mineral Water Still 500ml", "24 pcs/case", "11,40 EUR", "19%"],
        ["BEV-1002", "Sparkling Water Lemon 330ml", "12x330ml", "7,80 EUR", "19%"],
        ["BEV-1003", "Organic Apple Juice 1L", "6 btls", "9,60 EUR", "7%"],
        ["--- PROMO SECTION ---", "", "", "", ""],
        ["BEV-1004", "Cold Brew Coffee Can 250ml", "1 box (24 pcs)", "28,80 EUR", "19%"],
        ["BEV-1005", "Electrolyte Sports Drink 500ml", "12-pack", "15,00 EUR", "19%"],
        ["TOTAL ITEMS: 5", "", "", "72,60 EUR", ""],
    ]
    s1_gt = [
        {"sku": "BEV-1001", "unit_price": 0.475, "pack_qty": 24, "pack_price": 11.40, "currency": "EUR"},
        {"sku": "BEV-1002", "unit_price": 0.65, "pack_qty": 12, "pack_price": 7.80, "currency": "EUR"},
        {"sku": "BEV-1003", "unit_price": 1.60, "pack_qty": 6, "pack_price": 9.60, "currency": "EUR"},
        {"sku": "BEV-1004", "unit_price": 1.20, "pack_qty": 24, "pack_price": 28.80, "currency": "EUR"},
        {"sku": "BEV-1005", "unit_price": 1.25, "pack_qty": 12, "pack_price": 15.00, "currency": "EUR"},
    ]
    with open(DATA_DIR / "supplier_1_fmcg_eu.csv", "w", newline="", encoding="utf-8") as f:
        csv.writer(f, delimiter=";").writerows(s1_raw)

    s2_raw = [
        ["NORTH AMERICA AFTERMARKET PARTS — Q4 DEALER SHEET", "", "", "", "", ""],
        ["Note: All prices USD per EACH unless noted", "", "", "", "", ""],
        ["Category", "Part #", "Item Description", "Case Qty", "Dealer Unit $", "Stock"],
        ["FILTERS", "", "", "", "", ""],
        ["Filters", "AP-44010", "Synthetic Oil Filter Spin-On", "10 ea", "$6.45", "In Stock"],
        ["Filters", "AP-44022", "Cabin Air Filter Carbon", "Box of 5", "$11.20", "In Stock"],
        ["", "", "", "", "", ""],
        ["BRAKES", "", "", "", "", ""],
        ["Brakes", "AP-55100", "Ceramic Front Brake Pad Set (4 pcs/set)", "4", "$24.80", "Low"],
        ["Brakes", "AP-55109", "Vented Rotor 320mm", "2/carton", "$42.50", "In Stock"],
        ["Brakes", "AP-55115", "Brake Wear Sensor Wire", "20 pcs", "$3.15", "In Stock"],
        ["* Prices subject to change without notice", "", "", "", "", ""],
    ]
    s2_gt = [
        {"sku": "AP-44010", "unit_price": 6.45, "pack_qty": 10, "pack_price": 64.50, "currency": "USD"},
        {"sku": "AP-44022", "unit_price": 11.20, "pack_qty": 5, "pack_price": 56.00, "currency": "USD"},
        {"sku": "AP-55100", "unit_price": 24.80, "pack_qty": 4, "pack_price": 99.20, "currency": "USD"},
        {"sku": "AP-55109", "unit_price": 42.50, "pack_qty": 2, "pack_price": 85.00, "currency": "USD"},
        {"sku": "AP-55115", "unit_price": 3.15, "pack_qty": 20, "pack_price": 63.00, "currency": "USD"},
    ]
    with open(DATA_DIR / "supplier_2_autoparts_us.csv", "w", newline="", encoding="utf-8") as f:
        csv.writer(f, delimiter=",").writerows(s2_raw)

    s3_raw = [
        ["ELECTRICAL SUPPLY CO — EXPORT SHEET (TAB-DELIMITED)", "", "", "", "", ""],
        ["Price", "Currency", "Price Basis", "Packaging", "Product Name", "SKU Code"],
        ["180.00", "USD", "PER_BOX", "100 pcs/box", "CAT6 Shielded RJ45 Connector", "EL-9001"],
        ["1,250.00", "USD", "PER_BOX", "50 units", "Smart WiFi DIN Circuit Breaker 16A", "EL-9002"],
        ["4.20", "USD", "PER_UNIT", "25/tray", "Industrial Pushbutton Switch 22mm", "EL-9003"],
        ["0.00", "USD", "PER_UNIT", "10", "DISCONTINUED LEGACY RELAY (DO NOT ORDER)", "EL-OLD0"],
        ["450.00", "USD", "PER_BOX", "30x1m", "Aluminum LED Channel Profile 1m", "EL-9004"],
        ["18.75", "USD", "PER_UNIT", "Box (12)", "IP67 Waterproof Junction Box", "EL-9005"],
        ["Subtotal", "", "", "", "5 active SKUs", ""],
    ]
    s3_gt = [
        {"sku": "EL-9001", "unit_price": 1.80, "pack_qty": 100, "pack_price": 180.00, "currency": "USD"},
        {"sku": "EL-9002", "unit_price": 25.00, "pack_qty": 50, "pack_price": 1250.00, "currency": "USD"},
        {"sku": "EL-9003", "unit_price": 4.20, "pack_qty": 25, "pack_price": 105.00, "currency": "USD"},
        {"sku": "EL-9004", "unit_price": 15.00, "pack_qty": 30, "pack_price": 450.00, "currency": "USD"},
        {"sku": "EL-9005", "unit_price": 18.75, "pack_qty": 12, "pack_price": 225.00, "currency": "USD"},
    ]
    with open(DATA_DIR / "supplier_3_electrical_tsv.tsv", "w", newline="", encoding="utf-8") as f:
        csv.writer(f, delimiter="\t").writerows(s3_raw)

    public_gt = {
        "supplier_1_fmcg_eu.csv": s1_gt,
        "supplier_2_autoparts_us.csv": s2_gt,
        "supplier_3_electrical_tsv.tsv": s3_gt,
    }
    (DATA_DIR / "ground_truth.json").write_text(json.dumps(public_gt, indent=2))
    print(f"Wrote 3 public sample sheets to {DATA_DIR}")


def mutate_table(raw_text: str, delimiter: str, seed: int) -> str:
    """
    Adversarial mutation: shuffles column order consistently across header+data rows,
    injects random junk banner/blank/comment rows, preserving semantic ground truth.
    """
    rng = random.Random(seed)
    rows = list(csv.reader(raw_text.splitlines(), delimiter=delimiter))
    if not rows:
        return raw_text
    max_cols = max(len(r) for r in rows)
    padded = [r + [""] * (max_cols - len(r)) for r in rows]

    perm = list(range(max_cols))
    rng.shuffle(perm)
    shuffled = [[r[i] for i in perm] for r in padded]

    junk_banner = [""] * max_cols
    junk_banner[0] = f"### AUTO-EXPORTED BATCH #{rng.randint(100,999)} — IGNORE ###"
    blank_row = [""] * max_cols
    insert_pos = rng.randint(1, max(1, len(shuffled) - 2))
    shuffled.insert(0, junk_banner)
    shuffled.insert(insert_pos, blank_row)

    buf = io.StringIO()
    csv.writer(buf, delimiter=delimiter).writerows(shuffled)
    return buf.getvalue()


if __name__ == "__main__":
    write_public_fixtures()
