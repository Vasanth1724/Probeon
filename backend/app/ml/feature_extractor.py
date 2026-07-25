def extract_features(url: str):
    features = {
        "url_length": len(url),
        "uses_https": url.startswith("https://"),
        "num_dots":url.count("."),
        "num_hyphens": url.count("-"),
        "num_digits": sum(c.isdigit() for c in url)
    }
    
    return features