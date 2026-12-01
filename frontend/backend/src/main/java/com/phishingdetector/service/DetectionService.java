
package com.phishingdetector.service;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.stereotype.Service;

import com.phishingdetector.model.DetectionResponse;

@Service
public class DetectionService {

    private final SafeBrowsingService safeBrowsingService;

    public DetectionService(SafeBrowsingService safeBrowsingService) {
        this.safeBrowsingService = safeBrowsingService;
    }

    private static final Pattern URL_PATTERN =
            Pattern.compile("(?i)\\b(?:https?://|www\\.)[^\\s<>]+");

    private static final Pattern EMAIL_PATTERN =
            Pattern.compile(
                "(?im)^\\s*(?:from|sender)\\s*:\\s*.*?([A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,})"
            );

    private static final Map<String, String[]> BRANDS =
            new LinkedHashMap<>();

    static {
        BRANDS.put("amazon", new String[]{"amazon.com", "amazon.in"});
        BRANDS.put("sbi", new String[]{"sbi.co.in", "onlinesbi.sbi"});
        BRANDS.put("google", new String[]{"google.com"});
        BRANDS.put("microsoft", new String[]{"microsoft.com"});
        BRANDS.put("paypal", new String[]{"paypal.com"});
        BRANDS.put("flipkart", new String[]{"flipkart.com"});
        BRANDS.put("apple", new String[]{"apple.com"});
        BRANDS.put("tcs", new String[]{"tcs.com"});
    }

    public DetectionResponse analyze(String type, String content) {

        if (content == null || content.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "Please enter a URL, email or message.");
        }

        if (type == null ||
                !(type.equalsIgnoreCase("url")
                || type.equalsIgnoreCase("email")
                || type.equalsIgnoreCase("message"))) {

            throw new IllegalArgumentException("Invalid detection type.");
        }

        String text = content.toLowerCase(Locale.ROOT);

        Set<String> indicators = new LinkedHashSet<>();
        int score = 0;

        // 1. Common phishing phrases

        String[][] suspiciousPhrases = {
            {"verify your account", "15"},
            {"account suspended", "20"},
            {"account will be blocked", "20"},
            {"bank account blocked", "20"},
            {"update your kyc", "15"},
            {"kyc verification", "12"},
            {"click here to verify", "15"},
            {"confirm your identity", "12"},
            {"unusual activity detected", "15"},
            {"your account has been limited", "18"},
            {"unauthorized transaction", "12"},
            {"you have won", "12"},
            {"claim your prize", "15"},
            {"lucky winner", "15"},
            {"selected as the winner", "15"},
            {"selected as a winner", "15"},
            {"free money", "15"},
            {"lottery winner", "15"},
            {"claim your reward", "12"},
            {"prize money", "12"},
            {"urgent action required", "15"},
            {"final warning", "12"}
        };

        for (String[] item : suspiciousPhrases) {
            if (text.contains(item[0])) {
                score += Integer.parseInt(item[1]);
                indicators.add("Suspicious phrase detected: " + item[0]);
            }
        }

        // 2. Job scam detection

        String[] jobWords = {
            "job offer", "work from home",
            "selected for the job", "job selection",
            "immediate joining", "recruitment process",
            "software developer position", "internship offer",
            "without interview", "no interview required",
            "guaranteed placement", "hr recruitment"
        };

        boolean jobRelated = containsAny(text, jobWords);

        if (jobRelated) {

            indicators.add("Recruitment-related content detected");

            String[] jobFees = {
                "registration fee", "refundable deposit",
                "pay registration", "processing fee",
                "security deposit", "interview fee",
                "training fee", "pay to get the job",
                "payment required", "offer letter fee",
                "placement fee"
            };

            if (containsAny(text, jobFees)) {
                score += 40;
                indicators.add("Possible recruitment payment scam detected");
            }

            if (containsAny(text, new String[]{
                "within 24 hours", "pay immediately",
                "limited vacancies", "urgent joining"
            })) {
                score += 12;
                indicators.add("Urgent job-related action requested");
            }

            if (containsAny(text, new String[]{
                "guaranteed selection",
                "selected without interview",
                "no interview required"
            })) {
                score += 18;
                indicators.add("Unusual job selection promise detected");
            }
        }

        // 3. Sensitive information detection

        String[] sensitiveWords = {
            "otp", "password", "cvv", "pin number",
            "credit card number", "bank details",
            "banking details", "account number",
            "debit card details", "atm pin", "upi pin"
        };

        boolean sensitiveFound = containsAny(text, sensitiveWords);

        if (sensitiveFound) {
            score += 20;
            indicators.add("Request or mention of sensitive information");
        }

        // 4. Payment detection

        String[] paymentWords = {
            "send money", "transfer money", "pay now",
            "make a payment", "processing charge",
            "processing fee", "refund processing fee",
            "refundable processing fee", "refund fee",
            "refundable amount", "claim fee",
            "pay a fee", "verification fee",
            "upi payment", "bank transfer", "advance payment",
            "redelivery charge", "delivery fee",
            "registration charge"
        };

        boolean paymentFound = containsAny(text, paymentWords);

        if (paymentFound) {
            score += 20;
            indicators.add("Payment-related request detected");
        }

        // 5. Urgency detection

        String[] urgencyWords = {
            "immediately", "within 24 hours",
            "within 24 hour", "expires today",
            "last chance", "act immediately",
            "today only", "account will be closed",
            "respond immediately", "within 1 hour",
            "within 30 minutes", "within 48 hours",
            "within 2 hours", "within two hours",
            "within 3 hours", "within 12 hours",
            "failure to complete", "will be cancelled",
            "refund will be cancelled",
            "order will be cancelled"
        };

        boolean urgencyFound = containsAny(text, urgencyWords);

        if (urgencyFound) {
            score += 10;
            indicators.add("Urgent action requested");
        }

        // 6. Parcel delivery scam detection

        String[] parcelWords = {
            "parcel", "package", "delivery",
            "redelivery", "delivery centre",
            "delivery center", "courier",
            "shipment", "tracking number"
        };

        boolean parcelRelated = containsAny(text, parcelWords);

        if (parcelRelated) {

            boolean deliveryProblem = containsAny(text, new String[]{
                "delivery attempt failed",
                "delivery could not be completed",
                "address information is incomplete",
                "address is incomplete",
                "parcel is on hold",
                "package is on hold",
                "delivery failed",
                "confirm your delivery address"
            });

            boolean deliveryPayment = containsAny(text, new String[]{
                "redelivery charge",
                "delivery fee",
                "release your parcel",
                "pay delivery",
                "delivery payment"
            });

            if (deliveryProblem) {
                score += 25;
                indicators.add("Suspicious parcel delivery problem detected");
            }

            if (deliveryPayment) {
                score += 20;
                indicators.add("Unexpected parcel delivery payment requested");
            }

            if (deliveryProblem && urgencyFound) {
                score += 10;
                indicators.add("Urgent parcel delivery action requested");
            }
        }

        // 7. UPI scam detection

        boolean upiRelated = containsAny(text, new String[]{
            "upi", "payment pending"
        });

        boolean pinRequest = containsAny(text, new String[]{
            "enter your upi pin",
            "share your upi pin",
            "provide your upi pin",
            "verify your upi pin",
            "confirm your upi pin",
            "enter pin to receive",
            "pin to receive money",
            "enter your pin to receive"
        });

        if (upiRelated && pinRequest) {
            score += 35;
            indicators.add("Suspicious UPI PIN request detected");
        }

        if (upiRelated && pinRequest &&
                containsAny(text, new String[]{
                    "release the amount",
                    "receive money",
                    "receive the payment",
                    "credit the amount",
                    "unlock payment"
                })) {

            score += 20;
            indicators.add("UPI PIN requested to receive money");
        }

        // 8. Fake refund detection

        boolean refundRelated = containsAny(text, new String[]{
            "refund", "cashback", "money back",
            "refund amount", "refund is waiting"
        });

        if (refundRelated) {

            indicators.add("Refund-related message detected");

            if (containsAny(text, new String[]{
                "processing charge", "processing fee",
                "refund fee", "claim fee",
                "pay to receive", "payment required",
                "pay a fee", "refundable processing fee"
            })) {

                score += 30;
                indicators.add("Unexpected payment requested for a refund");
            }

            if (sensitiveFound) {
                score += 15;
                indicators.add("Sensitive banking information requested for refund");
            }
        }

        // 9. Shopping and order cancellation scam detection

        boolean shoppingRelated = containsAny(text, new String[]{
            "amazon", "flipkart", "online order",
            "shopping order", "order confirmation",
            "order cancelled", "order canceled",
            "order has been cancelled",
            "order has been canceled"
        });

        boolean orderCancelled = containsAny(text, new String[]{
            "order has been cancelled",
            "order has been canceled",
            "your order is cancelled",
            "your order is canceled",
            "order cancellation"
        });

        boolean refundFee = containsAny(text, new String[]{
            "processing fee", "refund processing fee",
            "refundable processing fee", "refund fee",
            "pay a fee to receive your refund",
            "payment required for refund",
            "pay to receive your refund"
        });

        if (shoppingRelated && orderCancelled && refundRelated) {
            score += 15;
            indicators.add("Suspicious shopping order cancellation and refund pattern");
        }

        if (shoppingRelated && refundRelated && refundFee) {
            score += 20;
            indicators.add("Unexpected processing fee requested for shopping refund");
        }

        if (orderCancelled && refundRelated && urgencyFound) {
            score += 10;
            indicators.add("Urgent shopping refund cancellation warning");
        }

        // 10. Lottery scam detection

        boolean lotteryRelated = containsAny(text, new String[]{
            "lottery", "lucky winner",
            "cash prize", "prize money",
            "international lottery",
            "selected as a winner"
        });

        if (lotteryRelated && containsAny(text, new String[]{
            "processing charge", "claim fee",
            "registration fee", "pay to receive",
            "mandatory payment"
        })) {

            score += 25;
            indicators.add("Prize claim payment scam indicators detected");
        }

        // 11. KYC scam detection

        boolean kycRelated = containsAny(text, new String[]{
            "kyc", "bank account", "sbi account",
            "account verification"
        });

        if (kycRelated && containsAny(text, new String[]{
            "account will be blocked",
            "account will be suspended",
            "permanent account suspension",
            "update your kyc",
            "verify your account"
        })) {

            score += 20;
            indicators.add("Possible bank KYC impersonation detected");
        }

        // 12. Loan scam detection

        boolean loanRelated = containsAny(text, new String[]{
            "personal loan", "instant loan",
            "loan approval", "loan approved",
            "loan disbursement", "pre-approved loan",
            "pre approved loan"
        });

        if (loanRelated) {

            indicators.add("Loan-related content detected");

            if (containsAny(text, new String[]{
                "processing fee", "refundable fee",
                "advance fee", "pay to release",
                "pay before disbursement",
                "upfront payment"
            })) {

                score += 30;
                indicators.add("Advance payment requested for loan approval");
            }

            if (containsAny(text, new String[]{
                "without credit verification",
                "without credit check",
                "no credit check",
                "guaranteed loan approval",
                "instant approval without documents"
            })) {

                score += 20;
                indicators.add("Unusual loan approval promise detected");
            }

            if (containsAny(text, new String[]{
                "bank account details",
                "identity documents",
                "share your bank details",
                "submit your personal details"
            })) {

                score += 15;
                indicators.add("Sensitive information requested for loan");
            }

            if (urgencyFound) {
                score += 10;
                indicators.add("Urgent loan approval action requested");
            }
        }

        // 13. Electricity and utility scam detection

        boolean utilityRelated = containsAny(text, new String[]{
            "electricity bill", "electricity connection",
            "power supply", "electricity department",
            "electricity payment", "utility bill",
            "power connection"
        });

        if (utilityRelated) {

            if (containsAny(text, new String[]{
                "disconnected tonight",
                "connection will be disconnected",
                "electricity will be disconnected",
                "power supply will be stopped",
                "connection will be suspended",
                "disconnect your electricity"
            })) {

                score += 25;
                indicators.add("Threat of electricity disconnection detected");
            }

            if (containsAny(text, new String[]{
                "pay immediately", "clear the pending amount",
                "pay outstanding bill", "payment overdue",
                "pay your bill immediately"
            })) {

                score += 20;
                indicators.add("Urgent utility payment request detected");
            }

            if (urgencyFound) {
                score += 10;
                indicators.add("Urgent utility action requested");
            }
        }

        // 14. Email sender verification

        if (type.equalsIgnoreCase("email")) {

            Matcher matcher = EMAIL_PATTERN.matcher(content);

            if (matcher.find()) {

                String sender = matcher.group(1)
                        .toLowerCase(Locale.ROOT);

                String domain = sender.substring(
                        sender.lastIndexOf("@") + 1);

                for (Map.Entry<String, String[]> brand : BRANDS.entrySet()) {

                    String brandName = brand.getKey();

                    if (domain.contains(brandName)) {

                        boolean official = false;

                        for (String officialDomain : brand.getValue()) {
                            if (domain.equals(officialDomain)
                                    || domain.endsWith("." + officialDomain)) {
                                official = true;
                                break;
                            }
                        }

                        if (!official) {
                            score += 30;
                            indicators.add(
                                "Possible brand impersonation in sender: "
                                + brandName);
                        }
                    }
                }

                if (domain.equals("example.com")
                        || domain.endsWith(".example.com")) {

                    score += 10;
                    indicators.add("Sender uses a reserved example domain");
                }
            }
        }

        // 15. URL analysis and Google Safe Browsing

        if (type.equalsIgnoreCase("url")) {

            score += analyzeUrl(content, indicators);
            score += checkGoogleSafeBrowsing(content, indicators);

        } else {

            Matcher matcher = URL_PATTERN.matcher(content);
            Set<String> urls = new LinkedHashSet<>();

            while (matcher.find()) {

                String url = matcher.group();

                while (url.endsWith(".")
                        || url.endsWith(",")
                        || url.endsWith("!")
                        || url.endsWith("?")
                        || url.endsWith(")")
                        || url.endsWith(";")) {

                    url = url.substring(0, url.length() - 1);
                }

                urls.add(url);
            }

            for (String url : urls) {

                score += analyzeUrl(url, indicators);
                score += checkGoogleSafeBrowsing(url, indicators);
            }
        }

        // 16. Suspicious combinations

        if (sensitiveFound && urgencyFound) {
            score += 15;
            indicators.add("Urgent request involving sensitive information");
        }

        if (paymentFound && urgencyFound) {
            score += 15;
            indicators.add("Urgent payment request detected");
        }

        // 17. Final score

        score = Math.min(score, 100);

        String result;
        String riskLevel;
        String message;

        if (score >= 65) {

            result = "DANGEROUS";
            riskLevel = "HIGH";

            message = "High-risk content detected. Avoid clicking links "
                    + "or sharing personal and financial information.";

        } else if (score >= 30) {

            result = "SUSPICIOUS";
            riskLevel = "MEDIUM";

            message = "Suspicious indicators detected. Verify the sender "
                    + "before taking any action.";

        } else {

            result = "NO OBVIOUS THREAT";
            riskLevel = "LOW";

            message = "No major warning signs were detected. "
                    + "This does not guarantee that the content is safe.";
        }

        if (indicators.isEmpty()) {
            indicators.add("No known suspicious patterns detected");
        }

        return new DetectionResponse(
                result,
                score,
                riskLevel,
                message,
                new ArrayList<>(indicators));
    }

    // Google Safe Browsing check

    private int checkGoogleSafeBrowsing(
            String url,
            Set<String> indicators) {

        try {

            if (safeBrowsingService.isThreat(url)) {

                indicators.add(
                    "Google Safe Browsing identified this URL as unsafe");

                return 85;
            }

        } catch (Exception e) {

            indicators.add(
                "Google Safe Browsing check was unavailable");
        }

        return 0;
    }

    // Helper method

    private boolean containsAny(String text, String[] words) {

        for (String word : words) {
            if (text.contains(word)) {
                return true;
            }
        }

        return false;
    }

    // URL analysis

    private int analyzeUrl(
            String input,
            Set<String> indicators) {

        int score = 0;
        String url = input.trim();

        try {

            URI uri = URI.create(
                url.startsWith("http://")
                || url.startsWith("https://")
                ? url : "https://" + url);

            String host = uri.getHost();

            if (host == null || host.isEmpty()) {
                indicators.add("Invalid URL structure");
                return 30;
            }

            host = host.toLowerCase(Locale.ROOT);

            if (Pattern.matches("\\d{1,3}(\\.\\d{1,3}){3}", host)) {
                score += 25;
                indicators.add("URL uses an IP address instead of a domain");
            }

            if (host.contains("xn--")) {
                score += 25;
                indicators.add("Internationalized or unusual domain detected");
            }

            if (host.split("\\.").length > 4) {
                score += 12;
                indicators.add("Unusually long subdomain structure");
            }

            if ("http".equalsIgnoreCase(uri.getScheme())) {
                score += 10;
                indicators.add("URL does not use HTTPS");
            }

            if (uri.getRawUserInfo() != null) {
                score += 25;
                indicators.add("URL contains misleading user information");
            }

            String[] shortDomains = {
                "bit.ly", "tinyurl.com", "t.co",
                "is.gd", "cutt.ly", "rebrand.ly",
                "shorturl.at"
            };

            for (String domain : shortDomains) {
                if (host.equals(domain) || host.endsWith("." + domain)) {
                    score += 20;
                    indicators.add("URL uses a shortened link");
                    break;
                }
            }

            for (Map.Entry<String, String[]> brand : BRANDS.entrySet()) {

                String brandName = brand.getKey();

                if (host.contains(brandName)) {

                    boolean official = false;

                    for (String officialDomain : brand.getValue()) {
                        if (host.equals(officialDomain)
                                || host.endsWith("." + officialDomain)) {
                            official = true;
                            break;
                        }
                    }

                    if (!official) {
                        score += 30;
                        indicators.add("Possible fake " + brandName + " website");
                    }
                }
            }

            String path = (host + uri.getPath() + uri.getQuery())
                    .toLowerCase(Locale.ROOT);

            String[] suspiciousWords = {
                "login-verify", "account-verify",
                "secure-login", "claim-prize",
                "free-reward", "kyc-verify",
                "password-reset", "bank-update",
                "otp-verify", "payment-confirm",
                "parcel-redelivery", "delivery-confirm",
                "refund-claim", "upi-verify",
                "order-cancel", "refund-process",
                "loan-approval", "electricity-bill"
            };

            for (String word : suspiciousWords) {
                if (path.contains(word)) {
                    score += 12;
                    indicators.add("Suspicious URL keyword: " + word);
                }
            }

            if (url.length() > 120) {
                score += 10;
                indicators.add("Unusually long URL");
            }

            if (host.chars().filter(ch -> ch == '-').count() >= 3) {
                score += 10;
                indicators.add("Domain contains multiple hyphens");
            }

        } catch (IllegalArgumentException e) {
            score += 30;
            indicators.add("Malformed or invalid URL");
        }

        return score;
    }
}
