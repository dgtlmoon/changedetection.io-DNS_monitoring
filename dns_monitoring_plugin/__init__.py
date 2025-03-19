"""DNS Zone Monitoring Plugin for ChangeDetection.io"""
import hashlib
import json
import tldextract
import dns.resolver
import dns.zone
import dns.rdatatype
import dns.query
import dns.message
import dns.name
from datetime import datetime
from changedetectionio.processors.pluggy_interface import hookimpl
from changedetectionio.content_fetchers.base import Fetcher

class DNSMonitoringFetcher(Fetcher):
    """Custom fetcher that performs comprehensive DNS lookups"""
    
    def __init__(self):
        super().__init__()
        # Define public DNS servers to query
        self.nameservers = [
            '8.8.8.8',    # Google DNS
            '1.1.1.1',    # Cloudflare DNS
            '9.9.9.9',    # Quad9 DNS
            '208.67.222.222'  # OpenDNS
        ]
        
        # Define all common DNS record types to check
        self.record_types = [
            'A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA', 
            'SRV', 'CAA', 'DNSKEY', 'DS', 'NSEC', 'NSEC3',
            'RRSIG', 'PTR'
        ]
        
    def run(self, url, timeout, request_headers, request_body, request_method, ignore_status_codes, 
            current_include_filters, is_binary, empty_pages_are_a_change):
        # Extract the domain from the URL
        ext = tldextract.extract(url.strip())
        domain = f"{ext.domain}.{ext.suffix}"
        
        try:
            # Store all DNS data in this dictionary
            dns_data = {
                "domain": domain,
                "records": {},
                "errors": []
            }
            
            # Create a special resolver instance for each nameserver
            for nameserver in self.nameservers:
                resolver = dns.resolver.Resolver()
                resolver.nameservers = [nameserver]
                resolver.timeout = timeout
                resolver.lifetime = timeout
                
                ns_data = {}
                dns_data["records"][nameserver] = ns_data
                
                # Query each record type
                for record_type in self.record_types:
                    try:
                        answers = resolver.resolve(domain, record_type)
                        record_data = []
                        
                        for rdata in answers:
                            if hasattr(rdata, 'to_text'):
                                record_data.append(rdata.to_text())
                            else:
                                record_data.append(str(rdata))
                                
                        ns_data[record_type] = {
                            "records": record_data
                        }
                    except dns.resolver.NoAnswer:
                        # No records of this type, which is normal for many record types
                        pass
                    except dns.resolver.NXDOMAIN:
                        dns_data["errors"].append(f"Domain {domain} does not exist (from {nameserver})")
                        break
                    except Exception as e:
                        error_message = f"Error querying {record_type} records from {nameserver}: {str(e)}"
                        dns_data["errors"].append(error_message)
            
            # Add special record type handling for email security records
            try:
                # Check for SPF record (usually in TXT records)
                if 'TXT' in dns_data["records"][self.nameservers[0]]:
                    spf_records = []
                    for record in dns_data["records"][self.nameservers[0]]["TXT"]["records"]:
                        if record.startswith('"v=spf1') or record.startswith('v=spf1'):
                            spf_records.append(record)
                    
                    if spf_records:
                        dns_data["spf"] = spf_records
                
                # Check for DMARC record (usually in TXT records of _dmarc.domain)
                try:
                    resolver = dns.resolver.Resolver()
                    resolver.nameservers = [self.nameservers[0]]
                    dmarc_domain = f"_dmarc.{domain}"
                    answers = resolver.resolve(dmarc_domain, 'TXT')
                    
                    dmarc_records = []
                    for rdata in answers:
                        record_text = rdata.to_text()
                        if 'v=DMARC1' in record_text:
                            dmarc_records.append(record_text)
                    
                    if dmarc_records:
                        dns_data["dmarc"] = dmarc_records
                except Exception as e:
                    # DMARC record might not exist
                    pass
                
                # Check for DKIM records
                # Note: We'd need to know selector names, which vary by domain
                # Common selectors: google, default, selector1, selector2, etc.
                common_selectors = ['default', 'google', 'selector1', 'selector2', 'dkim']
                dkim_records = {}
                
                for selector in common_selectors:
                    try:
                        dkim_domain = f"{selector}._domainkey.{domain}"
                        answers = resolver.resolve(dkim_domain, 'TXT')
                        
                        for rdata in answers:
                            record_text = rdata.to_text()
                            if 'v=DKIM1' in record_text:
                                dkim_records[selector] = record_text
                    except Exception:
                        # This selector might not exist
                        pass
                
                if dkim_records:
                    dns_data["dkim"] = dkim_records
                    
            except Exception as e:
                dns_data["errors"].append(f"Error checking email security records: {str(e)}")
                
            # No subdomain scanning - focusing only on the exact domain given
            pass
            
            # Only check nameserver availability without recording response times
            dns_health = {}
            for nameserver in self.nameservers:
                try:
                    resolver = dns.resolver.Resolver()
                    resolver.nameservers = [nameserver]
                    resolver.resolve(domain, 'A')
                    dns_health[nameserver] = {
                        "status": "available"
                    }
                except Exception as e:
                    dns_health[nameserver] = {
                        "status": "error",
                        "error": str(e)
                    }
            
            dns_data["health_metrics"] = dns_health
            
            # Format the final output
            dns_report = self._format_dns_report(dns_data)
            
            # Set the content and status properties
            self.content = dns_report.encode('utf-8')
            self.status_code = 200
            self.headers = {
                'X-DNS-Domain': domain
            }
            
        except Exception as e:
            self.content = f"DNS lookup error: {str(e)}".encode('utf-8')
            self.status_code = 500
            self.headers = {}
    
    def _format_dns_report(self, dns_data):
        """Format DNS data into a human-readable report"""
        report = []
        
        report.append(f"=== DNS MONITORING REPORT FOR {dns_data['domain']} ===")
        report.append("")
        
        # Add error summary if any
        if dns_data["errors"]:
            report.append("=== ERRORS ===")
            for error in dns_data["errors"]:
                report.append(f"* {error}")
            report.append("")
        
        # Report DNS records by nameserver and type
        report.append("=== DNS RECORDS ===")
        
        for nameserver, ns_records in dns_data["records"].items():
            report.append(f"\n--- Records from {nameserver} ---")
            
            for record_type, data in sorted(ns_records.items()):
                report.append(f"\n{record_type} Records:")
                for record in data["records"]:
                    report.append(f"  {record}")
        
        # Add email security section if present
        if "spf" in dns_data or "dmarc" in dns_data or "dkim" in dns_data:
            report.append("\n=== EMAIL SECURITY RECORDS ===")
            
            if "spf" in dns_data:
                report.append("\nSPF Records:")
                for record in dns_data["spf"]:
                    report.append(f"  {record}")
            
            if "dmarc" in dns_data:
                report.append("\nDMARC Records:")
                for record in dns_data["dmarc"]:
                    report.append(f"  {record}")
            
            if "dkim" in dns_data:
                report.append("\nDKIM Records:")
                for selector, record in dns_data["dkim"].items():
                    report.append(f"  {selector}: {record}")
        
        # No subdomain section - focusing only on the exact domain given
        
        # Add health metrics without response times
        report.append("\n=== DNS SERVER AVAILABILITY ===")
        for nameserver, health in dns_data["health_metrics"].items():
            if health["status"] == "available":
                report.append(f"  {nameserver}: Available")
            else:
                report.append(f"  {nameserver}: Error - {health['error']}")
        
        return "\n".join(report)
    
    def quit(self):
        # Nothing to clean up
        pass

class DNSMonitoringProcessor(object):
    """Processor for DNS data"""
    
    datastore = None
    fetcher = None
    watch = None
    
    def __init__(self, *args, datastore, watch_uuid, **kwargs):
        super().__init__(*args, **kwargs)
        self.datastore = datastore
        self.watch = datastore.data['watching'].get(watch_uuid)
        self.fetcher = DNSMonitoringFetcher()
    
    def call_browser(self, preferred_proxy_id=None):
        """Perform the DNS lookups"""
        # No proxy support needed for DNS lookups
        url = self.watch.link
        
        # We use the same params as the original method but ignore most of them
        self.fetcher.run(
            url=url,
            timeout=60,  # DNS lookups usually don't need long timeouts
            request_headers={},  # Not applicable for DNS
            request_body=None,   # Not applicable for DNS
            request_method='GET', # Not applicable for DNS
            ignore_status_codes=False,
            current_include_filters=None,
            is_binary=False,
            empty_pages_are_a_change=False
        )
    
    def run_changedetection(self, watch):
        """Check if DNS data has changed"""
        update_obj = {'last_notification_error': False, 'last_error': False}
        
        # Check if we have content from the fetcher
        dns_content = self.fetcher.content
        
        if not dns_content:
            dns_content = b''
        
        # Calculate MD5 of the content
        current_md5 = hashlib.md5(dns_content).hexdigest()
        
        # Compare with previous MD5 if it exists
        previous_md5 = watch.get('previous_md5', '')
        update_obj["previous_md5"] = current_md5
        
        # Detect if there's a change
        changed_detected = previous_md5 != current_md5 and previous_md5 != ''
        
        # Convert bytes to string
        dns_text = dns_content.decode('utf-8') if dns_content else ''
        
        return changed_detected, update_obj, dns_text

class DNSMonitoringPlugin:
    """Plugin for DNS monitoring in changedetection.io"""
    
    @hookimpl
    def get_processor_name(self):
        return "dns_monitoring"
    
    @hookimpl
    def get_processor_description(self):
        return "DNS Zone Monitoring"
        
    @hookimpl
    def get_processor_version(self):
        return "0.1.0"
    
    @hookimpl
    def perform_site_check(self, datastore, watch_uuid):
        watch = datastore.data['watching'].get(watch_uuid)
        if watch and watch.get('processor') == 'dns_monitoring':
            return DNSMonitoringProcessor(datastore=datastore, watch_uuid=watch_uuid)
        return None
    
    @hookimpl
    def get_form_class(self, processor_name):
        if processor_name == 'dns_monitoring':
            # Use the default form as DNS monitoring doesn't need special settings
            from changedetectionio import forms
            return forms.processor_text_json_diff_form
        return None
    
    @hookimpl
    def get_watch_model_class(self, processor_name):
        if processor_name == 'dns_monitoring':
            # Return default Watch model
            from changedetectionio.model import Watch
            return Watch.model
        return None

# Create a plugin instance for the entry point to use
plugin_instance = DNSMonitoringPlugin()