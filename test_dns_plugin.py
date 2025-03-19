#!/usr/bin/env python3
"""
Simple test script for the DNS monitoring plugin.
Use this to test the plugin independently of changedetection.io.
"""
import sys
from dns_monitoring_plugin import DNSMonitoringFetcher

def main():
    """Run a test of the DNS fetcher"""
    if len(sys.argv) < 2:
        print("Usage: python test_dns_plugin.py <domain>")
        sys.exit(1)
        
    domain = sys.argv[1]
    
    print(f"Testing DNS monitoring for domain: {domain}")
    fetcher = DNSMonitoringFetcher()
    
    # Run the fetcher
    fetcher.run(
        url=domain,
        timeout=60,
        request_headers={},
        request_body=None,
        request_method='GET',
        ignore_status_codes=False,
        current_include_filters=None,
        is_binary=False,
        empty_pages_are_a_change=False
    )
    
    # Print the results
    if fetcher.content:
        print(fetcher.content.decode('utf-8'))
    else:
        print("No content returned")
        
    print(f"Status code: {fetcher.status_code}")
    print(f"Headers: {fetcher.headers}")

if __name__ == "__main__":
    main()