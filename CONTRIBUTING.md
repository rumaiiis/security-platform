# Contributing

Contributions are welcome. Please open an issue first to discuss what you'd like to change.

## Setup

```bash
git clone https://github.com/rumaiiis/security-platform.git
cd security-platform
pip install -e .
python3 -m pytest tests/ -v
```

## Guidelines

- Write tests for new workflows and connectors
- Follow existing code style
- Keep demo data synthetic (RFC 5737 IPs, .test domains)
- Run `make test` before submitting a PR
