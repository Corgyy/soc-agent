"""SEC-01: no lab default credentials in tracked configuration/source files."""
from pathlib import Path

BANNED = ("MyS3cr37P450r.*-", "SecretPassword")
FILES = (
    "config.json",
    "docker-compose.yml",
    "orchestrator/wazuh_api_client.py",
)


def test_no_lab_default_credentials_are_committed():
    for filename in FILES:
        content = Path(filename).read_text(encoding="utf-8")
        for secret in BANNED:
            assert secret not in content, f"{filename} contains a lab default credential"
