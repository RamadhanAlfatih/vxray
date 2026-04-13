"""File Upload vulnerability detection."""

import re
from typing import List
from urllib.parse import urlparse
from modules.base import BaseModule
from core.config import Finding


class UploadModule(BaseModule):
    name = "upload"
    description = "File Upload Vulnerability Detection"

    async def scan(self, url: str) -> List[Finding]:
        findings = []

        resp = await self.http.get(url, cache=True)
        if resp.error:
            return findings

        # Detect upload forms
        upload_forms = re.findall(
            r'<form[^>]*enctype=["\']multipart/form-data["\'][^>]*>.*?</form>',
            resp.text, re.DOTALL | re.IGNORECASE
        )

        # Also detect file input fields
        file_inputs = re.findall(
            r'<input[^>]*type=["\']file["\'][^>]*>',
            resp.text, re.IGNORECASE
        )

        if not upload_forms and not file_inputs:
            return findings

        # Found upload functionality - test it
        for form_html in upload_forms:
            action_match = re.search(r'action=["\']([^"\']+)', form_html, re.IGNORECASE)
            if not action_match:
                continue

            action_url = action_match.group(1)
            if not action_url.startswith("http"):
                from urllib.parse import urljoin
                action_url = urljoin(url, action_url)

            # Extract field name
            name_match = re.search(
                r'<input[^>]*type=["\']file["\'][^>]*name=["\']([^"\']+)',
                form_html, re.IGNORECASE
            )
            field_name = name_match.group(1) if name_match else "file"

            # Test with various dangerous extensions
            finding = await self._test_upload(action_url, field_name, url)
            if finding:
                findings.append(finding)
                break

        if not findings and file_inputs:
            findings.append(self._make_finding(
                severity="info",
                title="File Upload Functionality Detected",
                url=url,
                description="File upload functionality was detected. Manual testing is recommended "
                            "to verify proper file type validation, size limits, and storage security.",
                evidence=f"Found {len(file_inputs)} file input field(s)",
                remediation="Validate file types server-side (not just extension). "
                            "Store uploads outside web root. Rename uploaded files. "
                            "Scan uploads for malware. Limit file sizes.",
                cwe="CWE-434",
                owasp="A01:2025 Broken Access Control",
            ))

        return findings

    async def _test_upload(self, upload_url: str, field_name: str, original_url: str) -> Finding | None:
        """Test file upload with safe payloads."""
        rand = self._random_string(10)
        boundary = self._random_string(16)

        # Test 1: Try uploading a file with double extension
        test_files = [
            (f"{rand}.php.jpg", "image/jpeg", f"<?php echo 'vxray_{rand}'; ?>", "PHP double extension"),
            (f"{rand}.php%00.jpg", "image/jpeg", f"<?php echo 'vxray_{rand}'; ?>", "Null byte bypass"),
            (f"{rand}.phtml", "text/html", f"<?php echo 'vxray_{rand}'; ?>", "Alternative PHP extension"),
            (f"{rand}.svg", "image/svg+xml",
             f'<svg xmlns="http://www.w3.org/2000/svg"><script>alert("vxray_{rand}")</script></svg>',
             "SVG with script"),
        ]

        for filename, content_type, content, technique in test_files:
            body = (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
                f"Content-Type: {content_type}\r\n"
                f"\r\n"
                f"{content}\r\n"
                f"--{boundary}--\r\n"
            )

            resp = await self.http.post(
                upload_url,
                headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
                data=body,
            )

            if resp.error:
                continue

            # Check if upload was accepted
            if resp.status in (200, 201, 301, 302):
                # Look for the uploaded file path in response
                path_match = re.search(
                    rf'["\'/][\w/]*{rand}[^"\'<>\s]*',
                    resp.text
                )

                if path_match:
                    uploaded_path = path_match.group()
                    return self._make_finding(
                        severity="high",
                        title=f"Unrestricted File Upload ({technique})",
                        url=original_url,
                        description=f"The server accepted a potentially dangerous file upload "
                                    f"using technique: {technique}. The file may have been saved to: {uploaded_path}",
                        evidence=f"Upload URL: {upload_url}, File: {filename}, Response path: {uploaded_path}",
                        payload=filename,
                        remediation="Validate file types server-side using magic bytes, not just extensions. "
                                    "Store uploads outside the web root. Use a CDN or object storage.",
                        cwe="CWE-434",
                        owasp="A01:2025 Broken Access Control",
                        cvss=8.8,
                    )

        return None
