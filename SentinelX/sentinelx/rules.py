# Tune these thresholds to your environment. Demo values are intentionally low.
RULES = {
    "brute_force": {"threshold": 5},
    "password_spray": {"unique_users": 4},
    "port_scan": {"unique_ports": 8},
}

# Example documentation/test indicators only. Replace with vetted, current threat intel.
# Never treat an IOC match alone as proof of compromise.
IOCS = {"203.0.113.77", "198.51.100.23"}
