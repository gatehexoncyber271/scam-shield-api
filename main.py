from fastapi import FastAPI
from pydantic import BaseModel
import re
from urllib.parse import urlparse

app = FastAPI(
    title="AI Scam, Phishing & Fake Link Detector API",
    description="Instantly detect phishing URLs, lookalike scam domains, and fraudulent SMS/Email messages with a 0-100 Risk Score.",
    version="1.0.0"
)

class ScanRequest(BaseModel):
    url: str = ""
    message_text: str = ""

SUSPICIOUS_TLDS = [".xyz", ".top", ".club", ".online", ".site", ".icu", ".buzz", ".tk", ".ml", ".ga"]
POPULAR_BRANDS = ["paypal", "google", "facebook", "amazon", "microsoft", "apple", "netflix", "binance", "bkash", "nagad", "chase", "bank"]
SCAM_KEYWORDS = [
    "urgent", "verify your account", "suspended", "click here", "claim your prize",
    "winner", "lottery", "otp", "pin code", "password expired", "bank alert",
    "act now", "limited time", "free gift", "security alert", "confirm identity"
]

@app.get("/")
def home():
    return {"status": "AI Scam & Phishing Detector API is Live!"}

@app.post("/scan-threat")
def scan_threat(req: ScanRequest):
    risk_score = 0
    reasons = []

    # ১. লিংক বা URL বিশ্লেষণ
    if req.url.strip():
        raw_url = req.url.strip().lower()
        if not raw_url.startswith("http"):
            raw_url = "http://" + raw_url

        parsed = urlparse(raw_url)
        domain = parsed.netloc

        if parsed.scheme != "https":
            risk_score += 20
            reasons.append("No HTTPS encryption (Insecure connection).")

        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", domain):
            risk_score += 45
            reasons.append("Uses raw IP address instead of a real domain name (High phishing risk).")

        if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
            risk_score += 25
            reasons.append("Uses a high-risk domain extension frequently abused by scammers.")

        if "@" in raw_url or domain.count("-") >= 2 or len(domain) > 35:
            risk_score += 20
            reasons.append("Deceptive URL structure or excessive hyphens detected.")

        # ছদ্মবেশী ব্র্যান্ড নাম চেক (Typosquatting)
        for brand in POPULAR_BRANDS:
            if brand in domain and not (domain == f"{brand}.com" or domain.endswith(f".{brand}.com")):
                risk_score += 40
                reasons.append(f"Possible brand impersonation targeting '{brand.upper()}'.")
                break

    # ২. মেসেজ বা ইমেইল টেক্সট বিশ্লেষণ
    if req.message_text.strip():
        msg_lower = req.message_text.lower()
        matched_words = [word for word in SCAM_KEYWORDS if word in msg_lower]
        if matched_words:
            risk_score += min(len(matched_words) * 15, 50)
            reasons.append(f"Detected social engineering / scam trigger phrases: {', '.join(matched_words)}.")

    risk_score = min(risk_score, 100)

    if risk_score >= 60:
        verdict = "DANGEROUS (High Scam/Phishing Probability)"
    elif risk_score >= 25:
        verdict = "SUSPICIOUS (Proceed with Caution)"
    else:
        verdict = "SAFE (No Major Threats Found)"

    return {
        "status": "success",
        "risk_score_out_of_100": risk_score,
        "verdict": verdict,
        "threat_indicators": reasons if reasons else ["Clean URL and text structure."],
        "advice": "Do not enter passwords, OTPs, or card details." if risk_score >= 25 else "Looks safe, but always verify the sender."
    }
