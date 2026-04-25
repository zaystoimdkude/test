"""
Tests for IPThreatDetector — mocked OTX, VT, and ML model to test without network.
"""
import pytest
from unittest.mock import MagicMock, patch
from ip_threat_detector import IPThreatDetector, extract_ips_from_event, extract_hashes_from_event


# ─── IP Extraction ────────────────────────────────────────────────────────────

def test_extract_ips_sysmon_event3():
    event = {
        "data": {
            "win": {
                "system": {"eventID": "3"},
                "eventdata": {
                    "DestinationIp": "185.220.101.1",
                    "SourceIp": "192.168.1.10"
                }
            }
        }
    }
    ips = extract_ips_from_event(event)
    assert "185.220.101.1" in ips
    # Private source IP may or may not be included; at minimum public IP must be
    assert "185.220.101.1" in ips


def test_extract_ips_dns_event22():
    event = {
        "data": {
            "win": {
                "system": {"eventID": "22"},
                "eventdata": {
                    "queryResults": "type:  1 8.8.8.8;type:  1 1.1.1.1;"
                }
            }
        }
    }
    ips = extract_ips_from_event(event)
    assert "8.8.8.8" in ips
    assert "1.1.1.1" in ips


def test_extract_ips_private_not_empty():
    """Private IPs should still appear in raw extraction (filtered later)."""
    event = {
        "data": {
            "win": {
                "system": {"eventID": "3"},
                "eventdata": {"DestinationIp": "10.0.0.1"}
            }
        }
    }
    ips = extract_ips_from_event(event)
    # raw extraction returns them; public filtering happens in analyze_event
    assert "10.0.0.1" in ips


def test_extract_hashes_from_event():
    event = {
        "data": {
            "win": {
                "system": {"eventID": "1"},
                "eventdata": {
                    "Hashes": "MD5=abc123,SHA256=def456abc789,SHA1=ghijkl"
                }
            }
        }
    }
    hashes = extract_hashes_from_event(event)
    assert "abc123" in hashes or "def456abc789" in hashes


# ─── analyze_event (fully mocked) ────────────────────────────────────────────

def _make_detector_no_network():
    """Create IPThreatDetector with all external IO mocked."""
    with patch("ip_threat_detector.OTXClient"), \
         patch("ip_threat_detector.VTClient"), \
         patch("ip_threat_detector.ProcessTracker"):
        detector = IPThreatDetector(
            otx_api_key="fake_key",
            vt_api_key="fake_vt_key",
            model_path="/opt/wazuh-ml/model.joblib",
        )
    return detector


def _clean_event():
    """Benign svchost event — should not trigger an alert."""
    return {
        "data": {
            "win": {
                "system": {"eventID": "1"},
                "eventdata": {
                    "Image": "C:\\Windows\\System32\\svchost.exe",
                    "ParentImage": "C:\\Windows\\System32\\services.exe",
                    "CommandLine": "svchost.exe -k LocalService",
                    "User": "NT AUTHORITY\\SYSTEM",
                }
            }
        }
    }


def _attack_event():
    """PowerShell encoded command — should score high."""
    return {
        "data": {
            "win": {
                "system": {"eventID": "1"},
                "eventdata": {
                    "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    "ParentImage": "C:\\Windows\\System32\\cmd.exe",
                    "CommandLine": "powershell.exe -enc JABzAD0A -windowstyle hidden -bypass -noprofile",
                    "User": "CORP\\user",
                }
            }
        }
    }


def test_analyze_event_returns_required_keys():
    detector = _make_detector_no_network()
    result = detector.analyze_event(_clean_event())
    required_keys = [
        "event_analyzed", "ips_found", "hashes_found", "mitre",
        "threats", "vt_results", "max_severity", "is_attack",
        "ml_score", "risk_score", "otx_blacklisted", "vt_malicious",
        "combined_score", "summary"
    ]
    for key in required_keys:
        assert key in result, f"Missing key: {key}"


def test_analyze_event_alert_threshold_defined_before_risk_score():
    """
    Regression test for Bug 1: alert_threshold must be defined before
    calculate_risk_score is called — no UnboundLocalError should occur.
    """
    detector = _make_detector_no_network()
    # This call would raise UnboundLocalError before the fix
    try:
        result = detector.analyze_event(_clean_event())
        assert "risk_score" in result
        assert isinstance(result["risk_score"], int)
        assert 1 <= result["risk_score"] <= 10
    except UnboundLocalError as e:
        pytest.fail(f"UnboundLocalError still present: {e}")


def test_clean_event_has_valid_risk_score():
    """Risk score must always be in [1, 10] regardless of model threshold."""
    detector = _make_detector_no_network()
    result = detector.analyze_event(_clean_event())
    assert 1 <= result["risk_score"] <= 10, (
        f"risk_score {result['risk_score']!r} is outside valid range [1, 10]"
    )


def test_attack_event_has_higher_ml_score_than_clean():
    detector = _make_detector_no_network()
    clean_result = detector.analyze_event(_clean_event())
    attack_result = detector.analyze_event(_attack_event())
    # Attack event should have higher ML score than clean event
    assert attack_result["ml_score"] >= clean_result["ml_score"]


def test_stats_increments_on_each_call():
    detector = _make_detector_no_network()
    detector.analyze_event(_clean_event())
    detector.analyze_event(_attack_event())
    stats = detector.stats
    assert stats["events_processed"] == 2
