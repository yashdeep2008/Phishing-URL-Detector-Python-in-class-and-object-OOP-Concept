from urllib.parse import urlsplit
import ipaddress
import re

class PhishingURLDetector:
    """Analyze a URL and estimate whether it has suspicious characteristics."""

    SUSPICIOUS_WORDS = {
        "login", "verify", "account", "update", "password", "signin",
        "confirm", "bank", "wallet", "recovery", "gift", "webscr",
    }

    URL_SHORTENERS = {
        "bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "cutt.ly",
    }

    def check_url(self, url):
        """Return a result dictionary containing a score, verdict, and reasons."""
        original_url = url.strip()
        if not original_url:
            return {"valid": False, "error": "Please enter a URL."}
        if any(character.isspace() for character in original_url):
            return {"valid": False, "error": "The URL must not contain spaces."}

        # Add a scheme when the user enters a URL such as example.com.
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", original_url):
            prepared_url = "http://" + original_url
        else:
            prepared_url = original_url

        try:
            parsed = urlsplit(prepared_url)
            hostname = parsed.hostname
            # Accessing .port also checks whether the port is written correctly.
            port = parsed.port
        except ValueError:
            return {"valid": False, "error": "The URL format is invalid."}

        if parsed.scheme.lower() not in {"http", "https"}:
            return {"valid": False, "error": "Only HTTP and HTTPS URLs can be checked."}
        if not hostname:
            return {"valid": False, "error": "No domain name was found in the URL."}

        hostname = hostname.lower().rstrip(".")
        score = 0
        reasons = []

        # 1. HTTPS is preferable, although HTTPS alone does not prove a site is safe.
        if parsed.scheme.lower() != "https":
            score += 1
            reasons.append("The URL does not use HTTPS.")

        # 2. An IP address used as the website host can be suspicious.
        is_ip_address = False
        try:
            ipaddress.ip_address(hostname)
            is_ip_address = True
            score += 3
            reasons.append("The website uses an IP address instead of a domain name.")
        except ValueError:
            pass

        # 3. The @ symbol can make the actual destination harder to notice.
        if "@" in parsed.netloc:
            score += 3
            reasons.append("The URL contains '@', which can hide the real destination.")

        # 4. Punycode can be used in look-alike internationalized domain names.
        if "xn--" in hostname:
            score += 2
            reasons.append("The domain contains Punycode, which can be used in look-alike domains.")

        # 5. URL shorteners hide the final destination until the link is opened.
        if hostname in self.URL_SHORTENERS:
            score += 2
            reasons.append("The URL uses a link-shortening service.")

        # 6. Many subdomain sections can make a domain harder to read.
        if not is_ip_address and len(hostname.split(".")) > 3:
            score += 1
            reasons.append("The domain contains several subdomain sections.")

        # 7. Look for common social-engineering words in the path and query only.
        path_and_query = (parsed.path + "?" + parsed.query).lower()
        found_words = sorted(word for word in self.SUSPICIOUS_WORDS if word in path_and_query)
        if found_words:
            score += 1
            reasons.append("The URL contains attention-grabbing words: " + ", ".join(found_words) + ".")

        # 8. Very long URLs deserve extra care.
        if len(original_url) > 200:
            score += 2
            reasons.append("The URL is unusually long (over 200 characters).")
        elif len(original_url) > 100:
            score += 1
            reasons.append("The URL is quite long (over 100 characters).")

        # 9. Several hyphens in the hostname can be a warning sign.
        if hostname.count("-") >= 3:
            score += 1
            reasons.append("The domain name contains several hyphens.")

        # 10. A non-standard port may be worth checking.
        if port is not None and port not in {80, 443}:
            score += 1
            reasons.append(f"The URL uses a non-standard port ({port}).")

        if score >= 3:
            verdict = "POTENTIALLY SUSPICIOUS"
        else:
            verdict = "NO STRONG WARNING SIGNS FOUND"

        if not reasons:
            reasons.append("No warning signs from this simple rule set were found.")

        return {
            "valid": True,
            "url": original_url,
            "score": score,
            "verdict": verdict,
            "reasons": reasons,
        }

def main():
    """Create an object and let the user check URLs until they exit."""
    detector = PhishingURLDetector()  # detector is an object of the class

    print("=" * 55)
    print("          PYTHON PHISHING URL DETECTOR")
    print("=" * 55)
    print("Enter a URL to analyze, or type 'exit' to quit.")
    print("This program checks the text only; it never opens the URL.\n")

    while True:
        user_url = input("Enter URL: ").strip()
        if user_url.lower() in {"exit", "quit"}:
            print("Program closed. Stay safe online!")
            break

        result = detector.check_url(user_url)
        print("\n--- Analysis Result ---")

        if not result["valid"]:
            print("Error:", result["error"])
        else:
            print("URL:", result["url"])
            print("Risk score:", result["score"])
            print("Status:", result["verdict"])
            print("Reasons:")
            for reason in result["reasons"]:
                print(" -", reason)

            print("\nSafety tip: Do not enter passwords or personal details on a site you do not trust.")

        print("-" * 55 + "\n")

if __name__ == "__main__":
    main()