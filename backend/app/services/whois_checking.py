from whois_service import get_whois_info
from ssl_checker import get_ssl_info
print(get_whois_info("https://www.google.com"))
print(get_ssl_info("https://www.google.com"))