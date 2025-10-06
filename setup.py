"""
Setup script for CyberSec OSINT Scanner
"""

from setuptools import setup, find_packages
import pathlib

# Read README
HERE = pathlib.Path(__file__).parent
README = (HERE / "README.md").read_text()

setup(
    name="cybersec-osint-scanner",
    version="1.0.0",
    description="Production-ready CLI tool for cybersecurity and OSINT URL scanning",
    long_description=README,
    long_description_content_type="text/markdown",
    author="Saurabh Tomar",
    author_email="saurabh@example.com",
    url="https://github.com/saurabhtomar/cybersec-osint-scanner",
    packages=find_packages(),
    python_requires=">=3.7",
    install_requires=[
        "requests>=2.28.0",
        "rich>=13.0.0",
        "urllib3>=1.26.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7.0.0",
            "pytest-mock>=3.10.0",
            "black>=22.0.0",
            "flake8>=6.0.0",
            "requests-mock>=1.9.0",
        ]
    },
    entry_points={
        "console_scripts": [
            "cybersec-scanner=main:main",
        ],
    },
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
        "Topic :: Internet :: WWW/HTTP",
        "Topic :: Software Development :: Libraries :: Python Modules",
    ],
    keywords="cybersecurity osint security scanner url vulnerability",
)
