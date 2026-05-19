from setuptools import setup, find_packages

setup(
    name="nids-ips-platform",
    version="1.0.0",
    description="AI-Powered Cloud-Aware Network Intrusion Detection and Prevention System",
    author="NIDS/IPS Platform",
    python_requires=">=3.9",
    packages=find_packages(),
    install_requires=[
        "PyQt6>=6.5.0",
        "scapy>=2.5.0",
        "scikit-learn>=1.3.0",
        "pandas>=2.0.0",
        "numpy>=1.24.0",
        "flask>=3.0.0",
        "flask-cors>=4.0.0",
        "joblib>=1.3.0",
        "matplotlib>=3.7.0",
        "psutil>=5.9.0",
    ],
    entry_points={
        "console_scripts": [
            "nids-platform=main:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Programming Language :: Python :: 3",
    ],
)
