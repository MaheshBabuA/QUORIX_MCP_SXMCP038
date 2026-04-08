import os
import httpx
from typing import Dict, Any

ABUSEIPDB_API_URL = "https://api.abuseipdb.com/api/v2/check"
MOCK_RESPONSE = {
    "data": {
        "ipAddress": "0.0.0.0",
        "abuseConfidenceScore": 85,
        "countryCode": "Unknown",
        "countryName": "Unknown",
        "usageType": "Unknown",
        "isp": "Unknown",
        "domain": "Unknown",
        "totalReports": 100,
        "lastReportedAt": "2024-03-20T10:00:00+00:00"
    },
    "note": "Mock Response - Rate limit reached or API key missing."
}

async def check_ip_reputation(ip_address: str) -> Dict[str, Any]:
    """
    Queries AbuseIPDB API for the reputation of a given IP address.
    Includes robust error handling and fallback to a mock response.
    """
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    
    if not api_key:
        mock = MOCK_RESPONSE.copy()
        mock["data"]["ipAddress"] = ip_address
        return mock

    headers = {
        'Accept': 'application/json',
        'Key': api_key
    }
    params = {
        'ipAddress': ip_address,
        'maxAgeInDays': '90'
    }

    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(ABUSEIPDB_API_URL, headers=headers, params=params)
            
            if response.status_code == 429:
                mock = MOCK_RESPONSE.copy()
                mock["data"]["ipAddress"] = ip_address
                return mock
            
            response.raise_for_status()
            return response.json()
            
    except Exception as e:
        mock = MOCK_RESPONSE.copy()
        mock["data"]["ipAddress"] = ip_address
        mock["note"] = f"Fallback to mock due to intelligence network interruption: {str(e)}"
        return mock
