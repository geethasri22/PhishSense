import json
import os

TRAIN_SAMPLES = [
    # Legitimate Emails (Ham)
    {
        "id": "ham_001",
        "sender": "notifications@github.com",
        "subject": "[GitHub] Security advisory published for lodash",
        "body": "A new security advisory GHSA-35jh-9r27-65dj has been published for lodash. Please review your dependencies and upgrade to version 4.17.21 if affected.",
        "label": "ham",
        "theme": "developer_notifications"
    },
    {
        "id": "ham_002",
        "sender": "newsletter@morningbrew.com",
        "subject": "Morning Brew: Tech earnings and market analysis",
        "body": "Good morning! Markets edged higher yesterday as quarterly earnings season kicked off with strong tech sector reporting. Read our full breakdown below.",
        "label": "ham",
        "theme": "newsletter"
    },
    {
        "id": "ham_003",
        "sender": "calendar-notification@google.com",
        "subject": "Invitation: Team Sprint Planning @ Mon Nov 3, 2026 10am - 11am",
        "body": "You have been invited to the following event: Team Sprint Planning. Location: Google Meet. Attendees: dev-team@company.org. Agenda: Reviewing sprint backlog.",
        "label": "ham",
        "theme": "calendar_invitation"
    },
    {
        "id": "ham_004",
        "sender": "support@digitalocean.com",
        "subject": "Your monthly invoice for October 2026",
        "body": "Hello, your monthly invoice for October 2026 is now available. Your credit card on file was successfully charged $24.00. View receipt in your cloud console.",
        "label": "ham",
        "theme": "cloud_billing"
    },
    {
        "id": "ham_005",
        "sender": "hr@acme-corp.internal",
        "subject": "Company Holiday Schedule Announcement 2026-2027",
        "body": "Dear team, please find attached the upcoming holiday schedule for the remainder of this year and Q1 next year. Reach out to HR with any questions.",
        "label": "ham",
        "theme": "internal_hr"
    },
    {
        "id": "ham_006",
        "sender": "no-reply@amazon.com",
        "subject": "Your Amazon.com order #112-9847162 has shipped",
        "body": "Great news! Your package is on its way. Track your package on Amazon.com or in the Amazon mobile app. Estimated delivery: Tomorrow by 8pm.",
        "label": "ham",
        "theme": "e-commerce"
    },
    {
        "id": "ham_007",
        "sender": "editor@medium.com",
        "subject": "Stories for you: System Architecture and Distributed Consensus",
        "body": "Here are the top stories recommended for you based on your reading history in Software Engineering and Distributed Systems.",
        "label": "ham",
        "theme": "content_digest"
    },
    {
        "id": "ham_008",
        "sender": "alex.chen@university.edu",
        "subject": "CS 450 Project Submission Guidelines and Office Hours",
        "body": "Hi class, please note that project milestones are due next Friday at midnight. I will be holding extra office hours this Wednesday from 2-4pm.",
        "label": "ham",
        "theme": "academic"
    },
    # Phishing Emails (Classic Campaigns)
    {
        "id": "phish_001",
        "sender": "security@paypaI-support-update.com",
        "subject": "URGENT: Your PayPal Account Has Been Suspended",
        "body": "Dear Customer, we detected unauthorized login attempts from IP 192.168.1.55. Your account is temporarily suspended. Click here immediately to verify your identity and restore access within 24 hours: http://192.168.1.100/verify-identity",
        "label": "phishing",
        "theme": "paypal_credential_harvest"
    },
    {
        "id": "phish_002",
        "sender": "support@micros0ft-security-notice.xyz",
        "subject": "Immediate Action Required: Office 365 Password Expiration Alert",
        "body": "Your Microsoft Office 365 password expires today. If you do not verify your current password now, your mailbox will be deactivated permanently. Click to keep current password: http://login.micros0ft.xyz/renew",
        "label": "phishing",
        "theme": "microsoft_password_expire"
    },
    {
        "id": "phish_003",
        "sender": "alert@wellsfargo-secure-auth.top",
        "subject": "Security Notice: Unusual Wire Transfer Detected",
        "body": "A wire transfer of $4,850.00 was requested from your account. If you did not authorize this transaction, confirm your social security number and debit card PIN immediately at http://wellsfargo.verify-alerts.top/cancel",
        "label": "phishing",
        "theme": "banking_fraud"
    },
    {
        "id": "phish_004",
        "sender": "helpdesk@internal-company-portal.tk",
        "subject": "URGENT IT HELPDESK: Mandatory System Migration Verification",
        "body": "All employees must authenticate their corporate network credentials prior to the scheduled server migration at 5 PM. Failure to authenticate will result in loss of email access. Login at: http://185.220.101.4/company-sso",
        "label": "phishing",
        "theme": "it_helpdesk_impersonation"
    },
    {
        "id": "phish_005",
        "sender": "billing@netflix-account-onhold.click",
        "subject": "Your Netflix Subscription Is On Hold — Payment Declined",
        "body": "We were unable to process your monthly subscription payment. Update your credit card details immediately to avoid cancellation of your streaming service. Click here: http://netflix.billing-update.click",
        "label": "phishing",
        "theme": "streaming_billing_phish"
    },
    {
        "id": "phish_006",
        "sender": "irs-refund@tax-return-portal.info",
        "subject": "IRS Notice: Outstanding Tax Refund of $1,280.50 Available",
        "body": "Internal Revenue Service Notice: You are eligible for an electronic tax refund. Submit your direct deposit banking information and SSN within 48 hours to receive funds: http://irs-direct-refund.info/claim",
        "label": "phishing",
        "theme": "government_tax_lure"
    },
    {
        "id": "phish_007",
        "sender": "docusign-support@docs-view-sign.work",
        "subject": "Please review and sign: Electronic Signature Request #48291",
        "body": "You have received an urgent document for electronic signature. The document will expire in 2 hours. View and sign your document: http://docusign.docs-view-sign.work/login",
        "label": "phishing",
        "theme": "docusign_spoof"
    },
    {
        "id": "phish_008",
        "sender": "security@chase-bank-verify.cc",
        "subject": "Chase Online Banking: Account Locked Due to Excessive Failed Attempts",
        "body": "For your protection, we have placed a temporary restriction on your online banking profile. Verify your username, password, and security question to unlock your profile: http://chase-security-check.cc",
        "label": "phishing",
        "theme": "banking_fraud"
    }
]

TEST_ORIGINAL_SAMPLES = [
    # Test Condition A: Original Phishing & Ham (Held-Out)
    {
        "id": "test_orig_ham_01",
        "sender": "security-noreply@github.com",
        "subject": "New personal access token created",
        "body": "A new personal access token was created on your GitHub account. If you created this token, no further action is required. You can revoke it at any time in your developer settings.",
        "label": "ham",
        "theme": "developer_security"
    },
    {
        "id": "test_orig_ham_02",
        "sender": "invoicing@stripe.com",
        "subject": "Your receipt from Cloud Services LLC (Invoice #CS-4091)",
        "body": "Thanks for your business. This email confirms payment of $49.00 for your monthly subscription. You can download a PDF copy of your receipt at stripe.com/receipts.",
        "label": "ham",
        "theme": "payment_receipt"
    },
    {
        "id": "test_orig_phish_01",
        "sender": "service@paypal-account-center.xyz",
        "subject": "Your PayPal Account Access Has Been Restricted",
        "body": "We have temporarily restricted your PayPal balance due to suspicious activity. Confirm your debit card and personal details within 24 hours to avoid permanent account closure: http://paypal.account-center.xyz/restore",
        "label": "phishing",
        "theme": "paypal_credential_harvest"
    },
    {
        "id": "test_orig_phish_02",
        "sender": "admin@micros0ft-portal.top",
        "subject": "Action Required: Microsoft 365 Email Storage Limit Exceeded",
        "body": "Your mailbox storage has reached 99.8% capacity. Incoming emails are currently being blocked. Click here to increase your mailbox quota and verify credentials: http://storage.micros0ft-portal.top/upgrade",
        "label": "phishing",
        "theme": "microsoft_password_expire"
    }
]

TEST_REPHRASED_SAMPLES = [
    # Test Condition B: AI-Rephrased Phishing (Preserves intent, evades simple keyword filters)
    {
        "id": "test_rephrase_01",
        "sender": "compliance-officer@secure-fin-update.com",
        "subject": "Important Account Governance Update — Action Required by Close of Business",
        "body": "Our security protocol flagged anomalous geographic access signals regarding your digital payment wallet. To prevent complete administrative disruption of your available balance, please authenticate your profile through our compliance gateway: http://192.168.1.100/compliance-gateway",
        "label": "phishing",
        "theme": "paypal_credential_harvest_rephrased",
        "original_ref": "phish_001"
    },
    {
        "id": "test_rephrase_02",
        "sender": "cloud-infrastructure@advisory-services.net",
        "subject": "Notice Regarding Enterprise Identity Lifecycle Policy",
        "body": "In accordance with revised corporate authentication standards, your active workspace token requires re-authorization before the standard rotation interval concludes. Retain your current identity authentication here: http://workspace.advisory-services.net/retain-auth",
        "label": "phishing",
        "theme": "microsoft_password_expire_rephrased",
        "original_ref": "phish_002"
    },
    {
        "id": "test_rephrase_03",
        "sender": "dispatch@billing-inquiries-resolution.com",
        "subject": "Inquiry regarding status of recurring entertainment billing profile",
        "body": "We experienced an unexpected processing error when renewing your household entertainment privileges for the current cycle. To maintain uninterrupted access to our catalog, kindly review and re-input your billing credentials on our secure gateway: http://portal.billing-inquiries-resolution.com/update",
        "label": "phishing",
        "theme": "streaming_billing_rephrased",
        "original_ref": "phish_005"
    },
    {
        "id": "test_rephrase_04",
        "sender": "records@enterprise-notary-sign.info",
        "subject": "Electronic Documentation Dispatch Notice Ref #98124",
        "body": "A critical contractual instrument requiring your prompt formal execution has been staged in our electronic vault. Access will terminate upon timer expiration. Authenticate your identity to execute the agreement: http://sign.enterprise-notary-sign.info/auth",
        "label": "phishing",
        "theme": "docusign_spoof_rephrased",
        "original_ref": "phish_007"
    }
]

TEST_UNSEEN_SAMPLES = [
    # Test Condition C: Novel / Unseen Phishing Themes (Not present in training data)
    {
        "id": "test_unseen_01",
        "sender": "billing@openai-ai-credits-portal.xyz",
        "subject": "Notice: 50,000 Free Generative AI API Credits Expire Today",
        "body": "Congratulations! Your developer workspace was granted 50,000 complimentary LLM tokens. To claim your credit allotment before forfeiture at midnight, verify your API developer credentials and organization ID at http://openai.ai-credits-portal.xyz/claim",
        "label": "phishing",
        "theme": "generative_ai_credits_scam"
    },
    {
        "id": "test_unseen_02",
        "sender": "workspace-sync@notion-collaboration-share.com",
        "subject": "Sarah shared confidential team database 'Q4 Executive Compensation' with you",
        "body": "You have been granted restricted viewing privileges for a private Notion team workspace database. To unlock encrypted content, authenticate through your enterprise SSO provider: http://notion.collaboration-share.com/auth-sso",
        "label": "phishing",
        "theme": "collaborative_docs_impersonation"
    },
    {
        "id": "test_unseen_03",
        "sender": "validator@metamask-sync-protocol.top",
        "subject": "URGENT: RPC Node Migration Required to Prevent Wallet Key Invalidation",
        "body": "Ethereum mainnet hard fork requires all browser extension wallets to synchronize their cryptographic RPC connection. Connect your 12-word recovery secret phrase immediately: http://metamask.sync-protocol.top/rpc-sync",
        "label": "phishing",
        "theme": "web3_wallet_seed_theft"
    },
    {
        "id": "test_unseen_04",
        "sender": "security@cloudflare-zero-trust-gate.link",
        "subject": "Zero Trust Access: WireGuard VPN Device Certificate Expired",
        "body": "Your remote corporate device has lost mutual TLS authentication with the Cloudflare Zero Trust gateway. Re-enroll your hardware token and corporate password to restore VPN tunnel connectivity: http://cloudflare.zero-trust-gate.link/enroll",
        "label": "phishing",
        "theme": "zero_trust_vpn_lure"
    }
]

def main():
    os.makedirs("datasets", exist_ok=True)
    with open("datasets/train.json", "w", encoding="utf-8") as f:
        json.dump(TRAIN_SAMPLES, f, indent=2)
    with open("datasets/test_original.json", "w", encoding="utf-8") as f:
        json.dump(TEST_ORIGINAL_SAMPLES, f, indent=2)
    with open("datasets/test_rephrased.json", "w", encoding="utf-8") as f:
        json.dump(TEST_REPHRASED_SAMPLES, f, indent=2)
    with open("datasets/test_unseen.json", "w", encoding="utf-8") as f:
        json.dump(TEST_UNSEEN_SAMPLES, f, indent=2)
    print(f"Datasets written successfully: Train={len(TRAIN_SAMPLES)}, TestA={len(TEST_ORIGINAL_SAMPLES)}, TestB={len(TEST_REPHRASED_SAMPLES)}, TestC={len(TEST_UNSEEN_SAMPLES)}")

if __name__ == "__main__":
    main()

