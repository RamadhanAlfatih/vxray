from setuptools import setup, find_packages

setup(
    name="vxray",
    version="1.0.0",
    description="Modern Web Vulnerability Scanner — 17 modules, 323+ payloads, OWASP 2025",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    author="VXRay Project",
    license="MIT",
    python_requires=">=3.10",
    install_requires=[
        "aiohttp>=3.9.0",
    ],
    packages=find_packages(),
    entry_points={
        "console_scripts": [
            "vxray=vxray:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security",
        "Topic :: Internet :: WWW/HTTP",
    ],
    keywords="security scanner vulnerability pentest owasp web xss sqli rce",
)
