# Contributing to VXRay

Thank you for your interest in contributing to VXRay! Here's how you can help.

## How to Contribute

### Reporting Bugs
- Open an issue with a clear description
- Include steps to reproduce
- Include your Python version and OS
- Attach relevant log output (redact sensitive URLs)

### Adding New Detection Modules
1. Create a new file in `modules/` following the pattern of existing modules
2. Extend `BaseModule` and implement the `scan()` method
3. Register your module in `core/engine.py` → `MODULE_MAP`
4. Add xray-style logging with `self._log_payload()`, `self._log_hit()`, `self._log_payload_err()`
5. Use `self._verify_not_false_positive()` to reduce false positives
6. Include proper CWE, OWASP, and CVSS references in findings

### Adding New Payloads
- Add payloads to the appropriate module's payload list
- Test against a controlled environment (DVWA, bWAPP, WebGoat, etc.)
- Ensure payloads are safe (no destructive operations)
- Name payloads descriptively (e.g., `linux_double_dot_bypass`, not `payload_17`)

### Improving False Positive Detection
- This is always welcome! False positives are the #1 issue in scanning tools
- Use canary tests, baseline comparison, and multi-step verification
- Document your verification approach

## Code Style
- Python 3.10+
- Type hints where practical
- Docstrings on classes and public methods
- Follow existing naming conventions

## Pull Request Process
1. Fork the repo and create your branch from `main`
2. Test your changes
3. Update the README if you add new features
4. Submit a PR with a clear description

## Testing
```bash
# Verify imports
python -c "from core.engine import MODULE_MAP; print(f'{len(MODULE_MAP)} modules OK')"

# Run against a test target
python vxray.py -u http://localhost:8080 --modules your_module --verbose
```

## Recommended Test Environments
- [DVWA](https://github.com/digininja/DVWA) - Damn Vulnerable Web Application
- [bWAPP](http://www.itsecgames.com/) - Buggy Web Application
- [WebGoat](https://github.com/WebGoat/WebGoat) - OWASP WebGoat
- [Juice Shop](https://github.com/juice-shop/juice-shop) - OWASP Juice Shop
- [VulnHub](https://www.vulnhub.com/) - Vulnerable VMs
