from setuptools import setup, find_packages

setup(
    name="mini-ids",
    version="1.0.0",
    description="A lightweight Intrusion Detection System",
    packages=find_packages(),
    python_requires=">=3.9",
    install_requires=[
        "scapy>=2.5.0",
    ],
    entry_points={
        "console_scripts": [
            "mini-ids=mini_ids.cli:main",
        ],
    },
)
