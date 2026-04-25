import pytest
from unittest.mock import MagicMock, patch
from otx_blacklist import OTXClient, is_private_ip

def test_is_private_ip():
    assert is_private_ip("192.168.1.1") == True
    assert is_private_ip("10.0.0.5") == True
    assert is_private_ip("8.8.8.8") == False
    assert is_private_ip("1.1.1.1") == False
    assert is_private_ip("invalid_ip") == True # treated as "skip"

@patch('otx_blacklist.requests.Session')
def test_otx_client_check_ip_mocked(mock_session):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "pulse_info": {
            "count": 5,
            "pulses": [{"name": "APT Test Pulse"}]
        },
        "country_code": "US",
        "sections": ["general", "reputation"]
    }
    
    mock_session_instance = mock_session.return_value
    mock_session_instance.get.return_value = mock_resp
    
    client = OTXClient(api_key="test_key")
    
    # Overwrite the session with our mock
    client._session = mock_session_instance
    
    # We mock _api_get carefully, or we can just let it hit the mock session
    # Since we use it for general, we need to mock it returning diff responses
    # Let's just mock _api_get directly for simplicity
    client._api_get = MagicMock(return_value=mock_resp.json.return_value)
    
    result = client.check_ip("8.8.8.8")
    assert result["ip"] == "8.8.8.8"
    assert result["blacklisted"] == True
    assert result["pulse_count"] == 5
    assert "APT Test Pulse" in result["pulse_names"]
    
def test_otx_client_check_private_ip():
    client = OTXClient(api_key="test_key")
    result = client.check_ip("10.0.5.5")
    assert result["blacklisted"] == False
    assert result["source"] == "private_skip"
