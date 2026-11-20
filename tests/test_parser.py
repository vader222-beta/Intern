import pytest
from app.core.parser import parse_and_validate_csv, is_valid_ip, parse_flexible_timestamp

def test_valid_csv_parsing():
    csv_text = """timestamp,source_ip,username,status,user_agent,failure_reason
2026-11-20 10:00:00,192.0.2.10,alex.turner,SUCCESS,Mozilla/5.0,
2026-11-20 10:01:00,192.0.2.11,emily.watson,FAILURE,Mozilla/5.0,Bad password
"""
    records, validation = parse_and_validate_csv(csv_text, "test.csv")
    assert len(records) == 2
    assert validation.valid_rows == 2
    assert validation.malformed_rows == 0
    assert validation.duplicate_rows == 0
    assert records[0].status == "SUCCESS"
    assert records[1].status == "FAILURE"

def test_empty_csv():
    records, validation = parse_and_validate_csv("", "empty.csv")
    assert len(records) == 0
    assert len(validation.validation_errors) > 0
    assert validation.validation_errors[0].error_type == "EMPTY_FILE"

def test_missing_essential_columns():
    csv_text = "random_col_1,random_col_2\nval1,val2\n"
    records, validation = parse_and_validate_csv(csv_text, "missing_cols.csv")
    assert len(records) == 0
    assert any(err.error_type == "MISSING_COLUMNS" for err in validation.validation_errors)

def test_malformed_rows_and_duplicates():
    csv_text = """timestamp,source_ip,username,status
2026-11-20 10:00:00,192.0.2.10,alex.turner,SUCCESS
2026-11-20 10:00:00,192.0.2.10,alex.turner,SUCCESS
INVALID_DATE,192.0.2.10,alex.turner,SUCCESS
2026-11-20 10:01:00,NOT_AN_IP,alex.turner,SUCCESS
2026-11-20 10:02:00,192.0.2.10,,SUCCESS
2026-11-20 10:03:00,192.0.2.10,alex.turner,WEIRD_STATUS
"""
    records, validation = parse_and_validate_csv(csv_text, "edge.csv")
    assert len(records) == 1  # only first valid row
    assert validation.duplicate_rows == 1
    assert validation.malformed_rows == 4

def test_ip_validation():
    assert is_valid_ip("192.0.2.1")
    assert is_valid_ip("127.0.0.1")
    assert is_valid_ip("localhost")
    assert is_valid_ip("2001:db8::1")
    assert not is_valid_ip("999.999.999.999")
    assert not is_valid_ip("not_an_ip")
    assert not is_valid_ip("")
