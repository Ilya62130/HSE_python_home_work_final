"""Пороговые значения детекторов до применения настроек профиля."""

DEFAULTS: dict[str, dict] = {
    "long_dns_names": {"threshold": 50},
    "high_entropy_domains": {"threshold": 4.0},
    "dns_flood_fixed_window": {"threshold": 100, "window": "1min"},
    "dns_flood_sliding_window": {"threshold": 100, "window": "1min"},
    "dns_dga": {
        "min_unique_domains": 50,
        "unique_ratio_threshold": 0.8,
        "window": "1min",
    },
    "dns_nxdomain": {
        "min_nxdomain_count": 20,
        "nxdomain_ratio_threshold": 0.5,
        "window": "1min",
    },
    "dns_beaconing": {
        "min_request_count": 10,
        "min_mean_interval": 5.0,
        "max_coefficient_variation": 0.1,
    },
    "vertical_port_scan": {"min_unique_ports": 20, "window": "1min"},
    "horizontal_port_scan": {"min_unique_hosts": 20, "window": "1min"},
}
