import re

# -------------------------------
# SIMULATED BLACKLISTS / RULES
# -------------------------------

suspicious_words = [
    "urgent", "verify", "password", "click",
    "won", "free", "prize", "account", "locked",
    "immediately", "reset", "bank"
]

suspicious_domains = [
    "g00gle", "gooogle", "paypa1", "secure-login",
    "bank-secure", "verify-account"
]

# -------------------------------
# EMAIL ANALYSIS
# -------------------------------

def analyze_email(email):
    email_lower = email.lower()
    score = 0
    reasons = []

    # keyword check
    for word in suspicious_words:
        if word in email_lower:
            score += 1
            reasons.append(f"Suspicious word detected: {word}")

    # link detection
    links = re.findall(r"http[s]?://[^\s]+", email_lower)
    if links:
        score += 2
        reasons.append("Contains external link(s)")

        # fake website detection inside links
        for link in links:
            for domain in suspicious_domains:
                if domain in link:
                    score += 2
                    reasons.append(f"Fake/suspicious domain detected in URL: {domain}")

    # urgency check
    if "urgent" in email_lower or "immediately" in email_lower:
        score += 1
        reasons.append("Uses urgency manipulation")

    # final decision
    if score >= 5:
        result = "🚨 HIGH RISK PHISHING EMAIL"
    elif score >= 3:
        result = "⚠️ SUSPICIOUS EMAIL"
    else:
        result = "✅ SAFE EMAIL"

    return result, score, reasons


# -------------------------------
# FAKE WEBSITE CHECKER
# -------------------------------

def check_website(url):
    url_lower = url.lower()
    score = 0
    reasons = []

    if not url_lower.startswith("http"):
        return "❌ INVALID URL FORMAT", 0, ["URL must start with http or https"]

    for domain in suspicious_domains:
        if domain in url_lower:
            score += 3
            reasons.append(f"Fake domain pattern detected: {domain}")

    if re.search(r"-login|-secure|-verify", url_lower):
        score += 2
        reasons.append("Suspicious login/security pattern in URL")

    if score >= 3:
        result = "🚨 PHISHING WEBSITE DETECTED"
    else:
        result = "✅ WEBSITE LOOKS SAFE"

    return result, score, reasons


# -------------------------------
# EMAIL HEADER SIMULATION
# -------------------------------

def check_email_header(sender):
    sender_lower = sender.lower()
    score = 0
    reasons = []

    if "bank" in sender_lower and "secure" in sender_lower:
        score += 2
        reasons.append("Fake banking domain pattern")

    if re.search(r"\d", sender_lower):
        score += 1
        reasons.append("Contains numbers in sender (possible spoofing)")

    if not sender_lower.endswith((".com", ".org", ".in")):
        score += 2
        reasons.append("Unusual domain format")

    if score >= 3:
        result = "⚠️ SPOOFED / FAKE EMAIL SENDER"
    else:
        result = "✅ SENDER LOOKS NORMAL"

    return result, score, reasons


# -------------------------------
# DISPLAY FUNCTION
# -------------------------------

def show_result(title, result, score, reasons):
    print("\n==============================")
    print(title)
    print("==============================")
    print("Result:", result)
    print("Risk Score:", score)
    print("Reasons:")
    if reasons:
        for r in reasons:
            print(" -", r)
    else:
        print(" - No threats detected")
    print("==============================\n")


# -------------------------------
# MAIN MENU SYSTEM
# -------------------------------

def menu():
    while True:
        print("\n====== PHISHING SECURITY TOOL ======")
        print("1. Analyze Email Content")
        print("2. Check Website URL")
        print("3. Check Email Sender (Header Simulation)")
        print("4. Test Sample Attack Scenario")
        print("5. Exit")

        choice = input("Enter choice: ")

        # EMAIL ANALYSIS
        if choice == "1":
            email = input("\nEnter email content: ")
            result, score, reasons = analyze_email(email)
            show_result("EMAIL ANALYSIS RESULT", result, score, reasons)

        # WEBSITE CHECK
        elif choice == "2":
            url = input("\nEnter website URL: ")
            result, score, reasons = check_website(url)
            show_result("WEBSITE ANALYSIS RESULT", result, score, reasons)

        # SENDER CHECK
        elif choice == "3":
            sender = input("\nEnter email sender address: ")
            result, score, reasons = check_email_header(sender)
            show_result("EMAIL HEADER ANALYSIS", result, score, reasons)

        # FULL SIMULATION
        elif choice == "4":
            print("\n--- RUNNING SIMULATED PHISHING ATTACK TEST ---")

            sample_email = "Urgent! Your account is locked. Click http://secure-login-bank.com now!"
            sample_url = "http://secure-login-bank.com"
            sample_sender = "admin@bank-secure-login.com"

            r1, s1, res1 = analyze_email(sample_email)
            r2, s2, res2 = check_website(sample_url)
            r3, s3, res3 = check_email_header(sample_sender)

            show_result("EMAIL SIMULATION", r1, s1, res1)
            show_result("WEBSITE SIMULATION", r2, s2, res2)
            show_result("SENDER SIMULATION", r3, s3, res3)

        elif choice == "5":
            print("Exiting system... Stay safe online! 🛡️")
            break

        else:
            print("Invalid choice. Try again.")


if __name__ == "__main__":
    menu()