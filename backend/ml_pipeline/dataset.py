"""Built-in labeled email dataset for reproducible training & evaluation (plus CSV loader)."""

from typing import List, Tuple

# Labels: Safe, Spam, Suspicious, Phishing, Malicious
SAMPLE_LABELED_EMAILS: List[Tuple[str, str]] = [
    # Safe
    ("Hi team, please find attached the Q4 engineering roadmap for tomorrow's 10am review.", "Safe"),
    ("Your monthly cloud infrastructure invoice is ready in the billing portal.", "Safe"),
    ("Reminder: Dentist appointment scheduled for Friday at 3:00 PM.", "Safe"),
    ("Thanks for submitting your pull request. I left two minor comments on the tests.", "Safe"),
    ("Meeting notes from today's architecture sync are published on Confluence.", "Safe"),
    ("Your package has been delivered to the front desk. Tracking number inside.", "Safe"),
    ("Weekly digest: 5 new articles in your subscribed engineering newsletter.", "Safe"),
    ("Please review the updated employee handbook before next Monday.", "Safe"),
    ("Can we reschedule our 1:1 from Tuesday afternoon to Wednesday morning?", "Safe"),
    ("Deployment to staging succeeded with zero errors. Ready for QA signoff.", "Safe"),
    ("Your flight itinerary for Boston next week is confirmed.", "Safe"),
    ("Happy birthday! Hope you have a wonderful weekend ahead.", "Safe"),
    # Spam
    ("CONGRATULATIONS! You have won a FREE cruise vacation! Claim your prize now!", "Spam"),
    ("Limited time offer: 80% OFF luxury watches! Buy now before stock runs out!", "Spam"),
    ("Earn $5,000 a week working from home with this simple trick! Click here!", "Spam"),
    ("Hot singles in your area are waiting to chat with you tonight!", "Spam"),
    ("Lowest mortgage rates ever! Refinance today with zero closing fees!", "Spam"),
    ("Get rich quick with our automated crypto trading bot! Guaranteed 300% returns!", "Spam"),
    ("Lose 20 pounds in 10 days with this miracle supplement! Order today!", "Spam"),
    ("Exclusive VIP casino bonus: $1000 free chips waiting for you!", "Spam"),
    ("Unsubscribe here - Mega clearance sale on all electronics 90% discount!", "Spam"),
    ("You have been selected for a free gift card survey! Complete in 2 minutes!", "Spam"),
    # Phishing
    ("URGENT: Your bank account has been suspended. Verify your password immediately at http://secure-bank-login.xyz", "Phishing"),
    ("Action Required: Unauthorized login detected on your Microsoft 365 account. Confirm credentials now.", "Phishing"),
    ("Your PayPal account is limited. Click here within 24 hours to avoid permanent closure.", "Phishing"),
    ("IT Helpdesk: Your corporate password expires today. Reset immediately using this portal link.", "Phishing"),
    ("Security Alert: Unusual sign-in activity. Enter your SSN and card details to unlock your account.", "Phishing"),
    ("DocuSign: You have a pending wire transfer document to sign. Login with your email password.", "Phishing"),
    ("IRS Tax Refund Notification: Submit your bank routing number to claim your pending refund.", "Phishing"),
    ("Apple ID locked due to suspicious billing activity. Verify payment method immediately.", "Phishing"),
    ("HR Notice: Mandatory salary adjustment form. Sign in with your corporate credentials.", "Phishing"),
    ("Your mailbox is 99% full. Upgrade storage now or incoming emails will bounce.", "Phishing"),
    # Suspicious
    ("Hello, I am the CEO. Are you at your desk? I need you to buy gift cards urgently and keep it confidential.", "Suspicious"),
    ("Please update our vendor bank account details for tomorrow's wire payment.", "Suspicious"),
    ("Unusual request: Can you send me the employee W2 tax forms as soon as possible?", "Suspicious"),
    ("Your account requires attention. Please review the attached link from an unfamiliar domain.", "Suspicious"),
    ("We noticed a login from a new device. If this wasn't you, reply with your phone number.", "Suspicious"),
    ("Payment overdue notice from external supplier. Click to view unverified invoice portal.", "Suspicious"),
    ("Confidential M&A document shared via external file-sharing link. Access expires soon.", "Suspicious"),
    ("Notice: Domain renewal pending. Verify ownership via external registrar link.", "Suspicious"),
    # Malicious
    ("Please open the attached invoice_macro.docm and enable macros to view the payment schedule.", "Malicious"),
    ("Urgent court subpoena attached: subpoena_viewer.exe. Run the executable to view case details.", "Malicious"),
    ("Scanned fax document attached: fax_report.scr. Double click to open.", "Malicious"),
    ("Payroll_Update.xlsm attached. Enable content to process your bonus.", "Malicious"),
    ("Windows Security Patch critical_update.bat attached. Execute immediately.", "Malicious"),
    ("DHL_Shipping_Label.iso attached. Mount the disk image to extract your delivery receipt.", "Malicious"),
    ("Remittance_Advice.vbs attached. Open script to confirm wire transfer.", "Malicious"),
    ("System_Diagnostic.ps1 attached. Run PowerShell script to fix VPN access.", "Malicious"),
]
