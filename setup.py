from setuptools import setup, find_packages

setup(
    name="changedetectionio_dns_monitoring",
    version="0.0.1",
    description="DNS zone record monitoring plugin for changedetection.io",
    author="WebTechnologies s.r.o.",
    author_email="dgtlmoon@gmail.com",
    packages=find_packages(),
    install_requires=[
        "changedetection.io>=0.50.0",
        "tldextract>=5.0.0",
        "dnspython>=2.3.0",
    ],
    entry_points={
        "changedetectionio_processors": [
            "dns_monitoring = dns_monitoring_plugin:plugin_instance"
        ]
    }
)