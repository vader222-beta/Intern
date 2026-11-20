import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"

def test_list_presets():
    response = client.get("/api/logs/presets")
    assert response.status_code == 200
    data = response.json()
    assert "presets" in data
    assert len(data["presets"]) >= 4

def test_load_preset():
    response = client.post("/api/logs/load-preset/full_synthetic")
    assert response.status_code == 200
    data = response.json()
    assert data["baseline"]["total_attempts"] > 100
    assert len(data["attack_clusters"]) > 0
    assert len(data["threat_models"]) >= 4
    assert len(data["recommendations"]) >= 5

def test_generate_report_and_exports():
    # Make sure a dataset is loaded
    client.post("/api/logs/load-preset/full_synthetic")
    
    # JSON report
    rep_res = client.get("/api/reports/generate?analyst_name=TestAnalyst")
    assert rep_res.status_code == 200
    rep_data = rep_res.json()
    assert "report_id" in rep_data
    assert "authorization_statement" in rep_data
    assert len(rep_data["findings"]) > 0

    # Markdown export
    md_res = client.get("/api/reports/export/markdown")
    assert md_res.status_code == 200
    assert "Report ID:" in md_res.text
    assert "Compliance and Authorization Statement" in md_res.text

    # HTML export
    html_res = client.get("/api/reports/export/html")
    assert html_res.status_code == 200
    assert "<!DOCTYPE html>" in html_res.text
    assert "Authorization & Compliance Confirmation:" in html_res.text
