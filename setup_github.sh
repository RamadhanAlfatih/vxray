#!/bin/bash
# ============================================================
# VXRay — GitHub Upload Script
# ============================================================
# 
# INSTRUCTIONS:
# 1. Create a new repository on GitHub:
#    - Go to https://github.com/new
#    - Name: vxray
#    - Description: Modern Web Vulnerability Scanner — 17 modules, 323+ payloads, OWASP 2025
#    - Public or Private (your choice)
#    - Do NOT initialize with README (we already have one)
#    - Click "Create repository"
#
# 2. Replace YOUR_USERNAME below with your GitHub username
#
# 3. Run this script:
#    chmod +x setup_github.sh
#    ./setup_github.sh
#
# ============================================================

# ── CONFIGURE THIS ──
GITHUB_USERNAME="YOUR_USERNAME"
REPO_NAME="vxray"
# ────────────────────

set -e

echo "🔧 Initializing VXRay git repository..."

# Initialize git
git init
git branch -M main

# Configure git (optional — uncomment and edit if needed)
# git config user.name "Your Name"
# git config user.email "your.email@example.com"

# Add all files
git add -A

# Initial commit
git commit -m "🚀 Initial release: VXRay v1.0.0 — Modern Web Vulnerability Scanner

- 17 detection modules (SQLi, XSS, RCE, SSTI, XXE, LFI, SSRF, CRLF, CORS, JWT, etc.)
- 323+ payloads with WAF bypass techniques
- Deep endpoint discovery (JS parsing, robots.txt, sitemap.xml)
- Live subdomain probing with color-coded status table
- Default credential testing (WordPress, Tomcat, Jenkins, etc.)
- Aggressive/Passive/Normal scan modes
- False positive reduction (canary tests, natural variance detection)
- xray-style real-time process logging
- Professional HTML/JSON/Markdown reports
- OWASP Top 10 2025 compliant
- Async engine with aiohttp"

# Add remote
git remote add origin "https://github.com/${GITHUB_USERNAME}/${REPO_NAME}.git"

# Push
echo ""
echo "📤 Pushing to GitHub..."
git push -u origin main

echo ""
echo "✅ Done! Your repository is live at:"
echo "   https://github.com/${GITHUB_USERNAME}/${REPO_NAME}"
echo ""
echo "🔗 Quick links:"
echo "   Clone: git clone https://github.com/${GITHUB_USERNAME}/${REPO_NAME}.git"
echo "   Issues: https://github.com/${GITHUB_USERNAME}/${REPO_NAME}/issues"
echo ""
