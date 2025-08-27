import csv
import json
import re
import sys
import ast
from typing import Any, Dict, List, Optional, Set, Tuple

NON_PII_ID_KEYS: Set[str] = {
    "transaction_id",
    "order_id",
    "product_id",
    "booking_reference",
    "ticket_id",
    "gst_number",
    "customer_id",
    "warehouse_code",
    "carrier",
}

PHONE_LIKE_KEYS: Set[str] = {"phone", "contact"}

AADHAR_KEYS: Set[str] = {"aadhar", "aadhaar"}
PASSPORT_KEYS: Set[str] = {"passport"}
UPI_KEYS: Set[str] = {"upi_id", "upi"}

EMAIL_KEYS: Set[str] = {"email"}
NAME_KEYS: Set[str] = {"name"}
FIRST_NAME_KEYS: Set[str] = {"first_name"}
LAST_NAME_KEYS: Set[str] = {"last_name"}
ADDRESS_KEYS: Set[str] = {"address"}
CITY_KEYS: Set[str] = {"city"}
PINCODE_KEYS: Set[str] = {"pin_code"}
IP_KEYS: Set[str] = {"ip_address"}
DEVICE_KEYS: Set[str] = {"device_id"}

UPI_PSP_HANDLES: Set[str] = {
    "upi",
    "ybl", "ibl", "axl", "apl",
    "okhdfcbank", "oksbi", "okaxis", "okicici", "okkotak", "okyesbank",
    "axisbank", "hdfcbank", "icici", "sbi", "kotak", "kmb", "yesbank", "fbl", "aubank",
    "pnb", "bob", "boi", "idbi", "idfcbank", "dbs", "citi", "hsbc", "canarabank", "federal",
    "paytm", "airtel", "barodampay", "okboi", "okpnb"
}

RE_TEN_DIGITS = re.compile(r'(?<!\d)(\d{10})(?!\d)')  
RE_AADHAR = re.compile(r'(?<!\d)(\d{4}\s?\d{4}\s?\d{4})(?!\d)')  
RE_EMAIL = re.compile(r'(?i)\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b')
RE_UPI_GENERIC = re.compile(r'\b([A-Za-z0-9._\-]+)@([A-Za-z][A-Za-z0-9.\-]*)\b')
RE_IPV4 = re.compile(
    r'\b('
    r'(25[0-5]|2[0-4]\d|1?\d?\d)\.'
    r'(25[0-5]|2[0-4]\d|1?\d?\d)\.'
    r'(25[0-5]|2[0-4]\d|1?\d?\d)\.'
    r'(25[0-5]|2[0-4]\d|1?\d?\d)'
    r')\b'
)
RE_IPV6 = re.compile(r'\b([0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b')

def is_upi_id(s: str) -> bool:
    m = RE_UPI_GENERIC.search(s or "")
    if not m:
        return False
    local, domain = m.group(1), m.group(2)
    domain_lower = domain.lower()
    if '.' in domain_lower and domain_lower not in UPI_PSP_HANDLES:
        return False
    return len(local) > 0

def is_full_name_value(s: str) -> bool:
    if not isinstance(s, str):
        return False
    tokens = [t for t in re.split(r'\s+', s.strip()) if t]
    if len(tokens) < 2:
        return False
    alpha_tokens = [t for t in tokens if re.search(r'[A-Za-z]', t)]
    return len(alpha_tokens) >= 2

def has_physical_address(record: Dict[str, Any]) -> bool:
    addr = ""
    for k in ADDRESS_KEYS:
        if k in record and isinstance(record[k], str) and record[k].strip():
            addr = record[k].strip()
            break
    if not addr:
        return False
    city_present = any((k in record and str(record[k]).strip()) for k in CITY_KEYS)
    pincode_val = None
    for k in PINCODE_KEYS:
        if k in record:
            pincode_val = str(record[k]).strip()
            break
    pin_ok = bool(pincode_val and re.fullmatch(r'\d{6}', re.sub(r'\D', '', pincode_val) or ""))
    return city_present or pin_ok

def is_email_value(s: str) -> bool:
    return bool(RE_EMAIL.search(s or ""))

def is_ipv4_value(s: str) -> bool:
    return bool(RE_IPV4.search(s or ""))

def is_ipv6_value(s: str) -> bool:
    return bool(RE_IPV6.search(s or ""))

def find_aadhar_in_text(s: str) -> List[str]:
    hits = []
    for m in RE_AADHAR.finditer(s or ""):
        raw = m.group(1)
        digits = re.sub(r'\D', '', raw)
        if len(digits) == 12:
            hits.append(raw)
    return hits

def find_passport_in_text(s: str) -> List[str]:
    return [m.group(1) for m in RE_PASSPORT.finditer(s or "")]

def find_phone_in_text(s: str) -> List[str]:
    return [m.group(1) for m in RE_TEN_DIGITS.finditer(s or "")]

def find_upi_in_text(s: str) -> List[str]:
    hits = []
    for m in RE_UPI_GENERIC.finditer(s or ""):
        full = m.group(0)
        if is_upi_id(full):
            hits.append(full)
    return hits

def mask_phone(num: str) -> str:
    digits = re.sub(r'\D', '', num)
    if len(digits) < 10:
        return "[REDACTED_PII]"
    core = digits[-10:]
    masked = core[:2] + "X" * 6 + core[-2:]
    return masked

def mask_aadhar(s: str) -> str:
    digits = re.sub(r'\D', '', s)
    if len(digits) != 12:
        return "[REDACTED_PII]"
    masked_digits = "X" * 8 + digits[-4:]
    return " ".join([masked_digits[i:i+4] for i in range(0, 12, 4)])

def mask_passport(s: str) -> str:
    if len(s) < 4:
        return "[REDACTED_PII]"
    return s[0] + "X" * (len(s) - 3) + s[-2:]

def mask_upi(s: str) -> str:
    m = RE_UPI_GENERIC.search(s or "")
    if not m:
        return "[REDACTED_PII]"
    local, domain = m.group(1), m.group(2)
    if len(local) <= 2:
        masked_local = local[0] + "X" * (len(local) - 1) if local else "X"
    elif len(local) == 3:
        masked_local = local[:2] + "X"
    else:
        masked_local = local[:2] + "X" * (len(local) - 3) + local[-1]
    return f"{masked_local}@{domain}"

def mask_email(s: str) -> str:
    m = RE_EMAIL.search(s or "")
    if not m:
        return "[REDACTED_PII]"
    full = m.group(0)
    local, domain = full.split("@", 1)
    if len(local) <= 2:
        masked_local = local[0] + "X" * (len(local) - 1) if local else "X"
    else:
        masked_local = local[:2] + "X" * (len(local) - 2)
    return masked_local + "@" + domain

def mask_full_name(s: str) -> str:
    if not isinstance(s, str):
        return "[REDACTED_PII]"
    parts = [p for p in re.split(r'(\s+)', s)]
    out = []
    for p in parts:
        if p.isspace():
            out.append(p)
        elif re.search(r'[A-Za-z]', p):
            out.append(p[0] + re.sub(r'[A-Za-z]', 'X', p[1:]))
        else:
            out.append(p)
    return "".join(out)

def mask_ip(s: str) -> str:
    if is_ipv4_value(s):
        def repl(m):
            octets = m.group(1).split(".")
            return ".".join(octets[:3] + ["xxx"])
        return RE_IPV4.sub(repl, s or "")
    if is_ipv6_value(s):
        def repl_v6(match):
            original = match.group(0)
            parts = original.split(":")
            if len(parts) <= 4:
                return ":".join(["x"] * len(parts))
            return ":".join(parts[:len(parts)-4] + ["x", "x", "x", "x"])
        return RE_IPV6.sub(repl_v6, s or "")
    return "[REDACTED_PII]"

def mask_device_id(s: str) -> str:
    s = "" if s is None else str(s)
    if len(s) <= 4:
        return "X" * len(s)
    return "X" * (len(s) - 4) + s[-4:]

def process_record(data: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:

    a_hits: List[Tuple[str, str]] = [] 
    b_factors: Set[str] = set()
    b_involved_keys: Dict[str, List[str]] = {"full_name": [], "email": [], "physical_address": [], "device_or_ip": []}

    has_first = any(k in data and str(data[k]).strip() for k in FIRST_NAME_KEYS)
    has_last = any(k in data and str(data[k]).strip() for k in LAST_NAME_KEYS)
    full_name_by_fields = has_first and has_last

    for key, val in data.items():
        key_l = key.lower()
        if key_l in NON_PII_ID_KEYS:
            continue
        sval = str(val) if val is not None else ""

        if key_l in AADHAR_KEYS:
            hits = find_aadhar_in_text(sval)
            if hits:
                a_hits.append((key, "aadhar"))

        if key_l in PASSPORT_KEYS:
            hits = find_passport_in_text(sval)
            if hits:
                a_hits.append((key, "passport"))

        if key_l in UPI_KEYS:
            hits = find_upi_in_text(sval)
            if hits:
                a_hits.append((key, "upi"))
            upi_m = RE_UPI_GENERIC.search(sval)
            if upi_m:
                local = upi_m.group(1)
                if re.fullmatch(r'\d{10,}', local):
                    a_hits.append((key, "phone"))

        if key_l in PHONE_LIKE_KEYS:
            hits = find_phone_in_text(sval)
            if hits:
                a_hits.append((key, "phone"))

    for key in NAME_KEYS:
        if key in data and is_full_name_value(str(data[key])):
            b_factors.add("full_name")
            b_involved_keys["full_name"].append(key)
            break
    if "full_name" not in b_factors and full_name_by_fields:
        b_factors.add("full_name")
        if any(k in data for k in FIRST_NAME_KEYS):
            b_involved_keys["full_name"].extend([k for k in FIRST_NAME_KEYS if k in data])
        if any(k in data for k in LAST_NAME_KEYS):
            b_involved_keys["full_name"].extend([k for k in LAST_NAME_KEYS if k in data])

    for key in EMAIL_KEYS:
        if key in data and is_email_value(str(data[key])):
            b_factors.add("email")
            b_involved_keys["email"].append(key)
            break

    if has_physical_address(data):
        b_factors.add("physical_address")
        for key in ADDRESS_KEYS:
            if key in data and str(data[key]).strip():
                b_involved_keys["physical_address"].append(key)
                break

    device_or_ip_found = False
    for key in IP_KEYS:
        if key in data and (is_ipv4_value(str(data[key])) or is_ipv6_value(str(data[key]))):
            device_or_ip_found = True
            b_involved_keys["device_or_ip"].append(key)
    for key in DEVICE_KEYS:
        if key in data and str(data[key]).strip():
            device_or_ip_found = True
            b_involved_keys["device_or_ip"].append(key)
    if device_or_ip_found:
        b_factors.add("device_or_ip")

    is_pii = bool(a_hits) or (len(b_factors) >= 2)
    redacted = dict(data)

    if not is_pii:
        return redacted, False

    for key, type_ in a_hits:
        orig_val = str(redacted.get(key, ""))
        if not orig_val:
            continue
        if type_ == "phone":
            def repl_phone(m):
                return mask_phone(m.group(1))
            redacted[key] = RE_TEN_DIGITS.sub(lambda m: repl_phone(m), orig_val)
        elif type_ == "aadhar":
            def repl_aad(m):
                return mask_aadhar(m.group(1))
            redacted[key] = RE_AADHAR.sub(lambda m: repl_aad(m), orig_val)
        elif type_ == "passport":
            def repl_pass(m):
                return mask_passport(m.group(1))
            redacted[key] = RE_PASSPORT.sub(lambda m: repl_pass(m), orig_val)
        elif type_ == "upi":
            def repl_upi(m):
                full = m.group(0)
                if is_upi_id(full):
                    return mask_upi(full)
                return full
            redacted[key] = RE_UPI_GENERIC.sub(lambda m: repl_upi(m), orig_val)

    if len(b_factors) >= 2:
        if "full_name" in b_factors:
            for key in set(b_involved_keys["full_name"]):
                redacted[key] = mask_full_name(str(redacted.get(key, "")))
        if "email" in b_factors:
            for key in set(b_involved_keys["email"]):
                redacted[key] = mask_email(str(redacted.get(key, "")))
        if "physical_address" in b_factors:
            for key in set(b_involved_keys["physical_address"]):
                redacted[key] = "[REDACTED_PII]"
        if "device_or_ip" in b_factors:
            for key in set(b_involved_keys["device_or_ip"]):
                if key.lower() in IP_KEYS:
                    redacted[key] = mask_ip(str(redacted.get(key, "")))
                else:
                    redacted[key] = mask_device_id(str(redacted.get(key, "")))

    return redacted, True

def parse_data_json(s: str) -> Optional[Dict[str, Any]]:
    if s is None:
        return None
    try:
        obj = json.loads(s)
        return obj if isinstance(obj, dict) else None
    except Exception:
        pass
    try:
        obj = json.loads(s.encode("utf-8").decode("unicode_escape"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        pass
    try:
        obj = ast.literal_eval(s)
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None

def find_header(reader: csv.DictReader, target: str) -> Optional[str]:
    target_l = target.lower().strip()
    for h in (reader.fieldnames or []):
        if h is None:
            continue
        if h.lower().strip() == target_l:
            return h
    return None

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 detector_full_candidate_name.py iscp_pii_dataset.csv")
        sys.exit(1)

    input_csv = sys.argv[1]
    output_csv = "redacted_output_candidate_full_name.csv"

    with open(input_csv, "r", newline="", encoding="utf-8") as fin, \
         open(output_csv, "w", newline="", encoding="utf-8") as fout:

        reader = csv.DictReader(fin)
        record_id_col = find_header(reader, "record_id")
        data_json_col = find_header(reader, "Data_json")
        if record_id_col is None or data_json_col is None:
            raise RuntimeError(f"Expected headers 'record_id' and 'Data_json' not found. Got: {reader.fieldnames}")

        fieldnames = ["record_id", "redacted_data_json", "is_pii"]
        writer = csv.DictWriter(fout, fieldnames=fieldnames)
        writer.writeheader()

        for row in reader:
            record_id = (row.get(record_id_col, "") or "").strip()
            data_raw = row.get(data_json_col, "")

            data_obj = parse_data_json(data_raw)
            if not isinstance(data_obj, dict):
                out_json_str = json.dumps({}, ensure_ascii=False)
                writer.writerow({
                    "record_id": record_id,
                    "redacted_data_json": out_json_str,
                    "is_pii": False
                })
                continue

            redacted_dict, is_pii = process_record(data_obj)
            out_json_str = json.dumps(redacted_dict, ensure_ascii=False, separators=(",", ": "))
            writer.writerow({
                "record_id": record_id,
                "redacted_data_json": out_json_str,
                "is_pii": is_pii
            })

    print(f"Done. Wrote: {output_csv}")

if __name__ == "__main__":
    main()
