import csv
import io
import ipaddress
import re
from datetime import datetime
from typing import List, Tuple, Dict, Any, Optional

from app.models.schemas import RawAuthRecord, LogValidationResult, ValidationErrorDetail

COMMON_TIMESTAMP_FORMATS = [
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%dT%H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y-%m-%d %H:%M:%SZ",
    "%Y-%m-%dT%H:%M:%SZ",
    "%d/%m/%Y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%Y/%m/%d %H:%M:%S",
]

HEADER_ALIASES = {
    "timestamp": ["timestamp", "time", "datetime", "date_time", "date", "event_time", "ts"],
    "source_ip": ["source_ip", "ip", "ip_address", "src_ip", "client_ip", "remote_addr"],
    "username": ["username", "user", "user_id", "account", "login", "email", "principal", "student_id"],
    "status": ["status", "result", "action", "outcome", "auth_status", "event_result", "event_type"],
    "user_agent": ["user_agent", "agent", "browser", "client", "http_user_agent"],
    "failure_reason": ["failure_reason", "reason", "message", "error", "error_code", "detail"],
}

STATUS_MAP = {
    "success": "SUCCESS",
    "successful": "SUCCESS",
    "ok": "SUCCESS",
    "pass": "SUCCESS",
    "200": "SUCCESS",
    "login_success": "SUCCESS",
    "failure": "FAILURE",
    "failed": "FAILURE",
    "fail": "FAILURE",
    "invalid": "FAILURE",
    "error": "FAILURE",
    "denied": "FAILURE",
    "401": "FAILURE",
    "login_failure": "FAILURE",
    "locked": "LOCKED",
    "lockout": "LOCKED",
    "blocked": "LOCKED",
}

def parse_flexible_timestamp(val: str) -> Optional[datetime]:
    if not val:
        return None
    val_clean = val.strip().replace("T", " ")
    if val_clean.endswith("Z"):
        val_clean = val_clean[:-1]
    
    # Try direct ISO first
    try:
        return datetime.fromisoformat(val.replace("Z", "+00:00"))
    except Exception:
        pass

    for fmt in COMMON_TIMESTAMP_FORMATS:
        try:
            return datetime.strptime(val.strip(), fmt)
        except Exception:
            continue
    return None

def is_valid_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    clean_ip = ip_str.strip().strip("'\"")
    # Also support localhost strings
    if clean_ip in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ipaddress.ip_address(clean_ip)
        return True
    except ValueError:
        return False

def parse_and_validate_csv(csv_content: str, filename: str = "uploaded_log.csv") -> Tuple[List[RawAuthRecord], LogValidationResult]:
    validation = LogValidationResult(filename=filename)
    records: List[RawAuthRecord] = []
    
    if not csv_content or not csv_content.strip():
        validation.validation_errors.append(
            ValidationErrorDetail(line_number=0, raw_content="", error_type="EMPTY_FILE", message="The provided CSV content is empty.")
        )
        return records, validation

    # Read lines using csv.reader
    lines = csv_content.strip().splitlines()
    validation.total_raw_rows = len(lines)

    if len(lines) < 2:
        validation.validation_errors.append(
            ValidationErrorDetail(line_number=1, raw_content=lines[0] if lines else "", error_type="INSUFFICIENT_DATA", message="CSV file contains headers but no data records.")
        )
        return records, validation

    reader = csv.reader(io.StringIO(csv_content))
    try:
        header_row = next(reader)
    except StopIteration:
        return records, validation

    raw_headers = [h.strip().lower() for h in header_row]
    validation.detected_headers = raw_headers

    # Map column names
    col_mapping: Dict[str, int] = {}
    for canon, aliases in HEADER_ALIASES.items():
        for idx, h in enumerate(raw_headers):
            # check exact or substring
            clean_h = re.sub(r"[^a-z0-9_]", "", h)
            if clean_h in aliases or any(alias in clean_h for alias in aliases):
                col_mapping[canon] = idx
                break

    # Required columns
    required = ["timestamp", "source_ip", "username", "status"]
    missing_req = [r for r in required if r not in col_mapping]
    if missing_req:
        validation.validation_errors.append(
            ValidationErrorDetail(
                line_number=1,
                raw_content=",".join(header_row),
                error_type="MISSING_COLUMNS",
                message=f"Missing essential CSV columns: {', '.join(missing_req)}. Found: {', '.join(raw_headers)}"
            )
        )
        validation.malformed_rows = len(lines) - 1
        return records, validation

    seen_fingerprints = set()
    line_number = 1  # 1 is header

    for row in reader:
        line_number += 1
        if not row or not any(field.strip() for field in row):
            # Empty row
            continue

        raw_line_str = ",".join(row)
        
        # Check column count
        if len(row) < len(col_mapping):
            validation.malformed_rows += 1
            validation.validation_errors.append(
                ValidationErrorDetail(
                    line_number=line_number,
                    raw_content=raw_line_str[:120],
                    error_type="MALFORMED_ROW_LENGTH",
                    message=f"Row has {len(row)} columns, expected at least {len(col_mapping)}."
                )
            )
            continue

        # Extract values
        ts_val = row[col_mapping["timestamp"]].strip() if col_mapping["timestamp"] < len(row) else ""
        ip_val = row[col_mapping["source_ip"]].strip() if col_mapping["source_ip"] < len(row) else ""
        user_val = row[col_mapping["username"]].strip() if col_mapping["username"] < len(row) else ""
        status_val = row[col_mapping["status"]].strip() if col_mapping["status"] < len(row) else ""
        
        ua_val = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
        if "user_agent" in col_mapping and col_mapping["user_agent"] < len(row):
            ua_raw = row[col_mapping["user_agent"]].strip()
            if ua_raw:
                ua_val = ua_raw

        reason_val = None
        if "failure_reason" in col_mapping and col_mapping["failure_reason"] < len(row):
            r_raw = row[col_mapping["failure_reason"]].strip()
            if r_raw:
                reason_val = r_raw

        # Field validation
        row_errors = []
        if not ts_val:
            row_errors.append("Missing timestamp")
            validation.missing_fields_count += 1
        else:
            parsed_dt = parse_flexible_timestamp(ts_val)
            if not parsed_dt:
                row_errors.append(f"Unparseable timestamp format: '{ts_val}'")

        if not ip_val:
            row_errors.append("Missing source IP")
            validation.missing_fields_count += 1
        elif not is_valid_ip(ip_val):
            row_errors.append(f"Invalid IP address format: '{ip_val}'")

        if not user_val:
            row_errors.append("Missing username")
            validation.missing_fields_count += 1

        norm_status = STATUS_MAP.get(status_val.lower(), None)
        if not norm_status:
            row_errors.append(f"Unknown authentication status: '{status_val}'")

        if row_errors:
            validation.malformed_rows += 1
            validation.validation_errors.append(
                ValidationErrorDetail(
                    line_number=line_number,
                    raw_content=raw_line_str[:120],
                    error_type="INVALID_FIELD_VALUES",
                    message="; ".join(row_errors)
                )
            )
            continue

        # Format standardized timestamp
        std_ts = parsed_dt.strftime("%Y-%m-%d %H:%M:%S")

        # Check duplicate
        fingerprint = (std_ts, ip_val, user_val, norm_status)
        if fingerprint in seen_fingerprints:
            validation.duplicate_rows += 1
            # We record duplicate count, but we still allow non-identical records or skip exact dupes
            continue
        seen_fingerprints.add(fingerprint)

        # Valid record created
        record = RawAuthRecord(
            timestamp=std_ts,
            source_ip=ip_val,
            username=user_val,
            status=norm_status,
            user_agent=ua_val,
            failure_reason=reason_val if norm_status != "SUCCESS" else None,
            line_number=line_number
        )
        records.append(record)
        validation.valid_rows += 1

    return records, validation
