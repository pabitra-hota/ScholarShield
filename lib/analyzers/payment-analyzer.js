import { splitIntoClauses } from "./clauses";

/**
 * Intent-based Payment & Fee Demand Analyzer.
 * Identifies advance-fee schemes, overpayment traps, tax deposits, cryptocurrency,
 * wire services, UPI handles, and Hindi/Odia payment demands while excluding
 * legitimate exonerations ("no application fee").
 */
const PAYMENT_CONTEXT_IN_CLAUSE = /(?:\b(?:pay|send|transfer|deposit|remit|scan|rs\.?|inr|rupees|rupaye|fee|charge|amount|jama|bhejein|bharen)\b|₹|रुपये|रुपए|जमा|भुगतान|ଟଙ୍କା|ଜମା|ପଠା|ଶୁଳ୍କ)/i;
const UPI_PREFIX_REGEX = /\bupi(?:\s*id)?\s*[:\-]\s*([\w.\-]{2,}@[a-z]{2,20})\b(?!\.)/i;
const UPI_HANDLE_NO_DOT_REGEX = /(?<![\w.])([\w.\-]{2,}@[a-z]{2,20})\b(?!\.[a-z])/i;

const PAYMENT_PATTERNS = [
    // 1. Overpayment / Refund Trap (CRITICAL, +40 pts)
    {
        id: "OVERPAYMENT_REFUND_TRAP",
        regex: /(?:accidentally\s+issued|excess\s+funds|refund\s+the\s+excess|wire\s+back|transfer\s+the\s+difference)/i,
        title: "Overpayment / Refund Scam Trap",
        severity: "CRITICAL",
        status: "SUSPICIOUS",
        description: "Detected language associated with overpayment scams (claiming funds were accidentally disbursed and demanding a wire return).",
        scoreContribution: 25,
        rawPoints: 40,
        limitations: "Legitimate scholarships never ask recipients to return 'excess' funds via wire or transfer.",
    },
    // 2. Advance-Fee & Tax/Clearance Traps (CRITICAL, +35 pts)
    {
        id: "ADVANCE_FEE_OR_TAX_DEMAND",
        regex: /(?:pay|wire|transfer|send|deposit|remit).{0,40}(?:fee|deposit|gst|tax|clearance|charge|excess|difference|auditor|voucher|wallet|crypto|usdt|gift\s*card|upi\s*qr)/i,
        title: "Advance-Fee, Tax or Clearance Deposit Demand",
        severity: "CRITICAL",
        status: "SUSPICIOUS",
        description: "Demanding monetary transfers, tax clearance deposits, or upfront fee deposits is a classic advance-fee fraud vector.",
        scoreContribution: 25,
        rawPoints: 35,
        limitations: "Authentic scholarship sponsors disburse funds without requiring applicants to pay advance taxes or clearance fees.",
    },
    // 3. Application / Processing Fees (HIGH, +10 pts)
    {
        id: "APPLICATION_OR_PROCESSING_FEE",
        regex: /\b(application\s*fee|processing\s*(?:fee|charge|cost)|registration\s*(?:fee|charge)|dossier\s*fee|evaluation\s*fee|handling\s*(?:fee|charge)|clearance\s*charge)\b/i,
        title: "Suspicious Upfront Payment Demand",
        severity: "HIGH",
        status: "SUSPICIOUS",
        description: "The submitted scholarship information mentions a fee required to secure or evaluate an application.",
        scoreContribution: 10,
        rawPoints: 10,
        limitations: "Some competitive exam bodies charge nominal fees, but general scholarship grants should be free.",
    },
    // 4. Specific Monetary Amount Demand (HIGH, +12 pts)
    {
        id: "SPECIFIC_FEE_AMOUNT",
        regex: /\b(?:pay|send|wire|deposit|submit|transfer)\s*(?:an?\s*(?:application\s*|processing\s*|small\s*)?fee\s*of\s*)?[$€£₹]\s*\d+(?:\.\d{2})?\b/i,
        title: "Explicit Monetary Payment Demand",
        severity: "HIGH",
        status: "SUSPICIOUS",
        description: "Detected an explicit monetary amount tied to a payment or wire instruction.",
        scoreContribution: 12,
        rawPoints: 12,
        limitations: "Explicit fees requested in scholarship text warrant careful independent verification.",
    },
    // 5. Refundable Deposit Trope (HIGH, +12 pts)
    {
        id: "REFUNDABLE_DEPOSIT",
        regex: /\b(refundable\s*(?:deposit|security|bond|guarantee)|security\s*deposit|refundable\s*caution)\b/i,
        title: "'Refundable Deposit' Scam Pattern",
        severity: "HIGH",
        status: "SUSPICIOUS",
        description: "Demanding a 'refundable deposit' before disbursal is a frequent loan/scholarship scam pattern.",
        scoreContribution: 12,
        rawPoints: 12,
        limitations: "Legitimate scholarships do not collect caution or security deposits.",
    },
    // 6. Cryptocurrency Demands (CRITICAL, +25 pts)
    {
        id: "CRYPTO_PAYMENT",
        regex: /\b(bitcoin|btc|usdt|tether|ethereum|crypto(?:currency)?|wallet\s*address|0x[a-fA-F0-9]{30,}|trc20|erc20)\b/i,
        title: "Cryptocurrency / Blockchain Payment",
        severity: "CRITICAL",
        status: "SUSPICIOUS",
        description: "Cryptocurrency payment requests are strongly associated with irreversible fraud.",
        scoreContribution: 15,
        rawPoints: 25,
        limitations: "No legitimate educational institution accepts scholarship application fees in crypto.",
    },
    // 6.5. Gift Card Demands (CRITICAL, +25 pts)
    {
        id: "GIFT_CARD_PAYMENT",
        regex: /\b(gift\s*card|amazon\s*(?:card|code)|apple\s*(?:gift|card)|itunes\s*card|google\s*play\s*card|steam\s*(?:card|wallet)|razer\s*gold)\b/i,
        title: "Gift Card Payment Request",
        severity: "CRITICAL",
        status: "SUSPICIOUS",
        description: "Gift card payment requests are a well-documented consumer fraud pattern.",
        scoreContribution: 15,
        rawPoints: 25,
        limitations: "Gift card payment demands have zero legitimate recovery mechanism.",
    },
    // 7. Untraceable Cash Wire Services (HIGH, +15 pts)
    {
        id: "UNTRACEABLE_WIRE_SERVICES",
        regex: /\b(western\s*union|moneygram|ria\s*money|money\s*transfer\s*service)\b/i,
        title: "Untraceable Cash Transfer Demand (Western Union / MoneyGram)",
        severity: "HIGH",
        status: "SUSPICIOUS",
        description: "Demanding cash transfers through Western Union or MoneyGram provides no transaction traceability.",
        scoreContribution: 12,
        rawPoints: 15,
        limitations: "Cash wire services are commonly used in impersonation scams.",
    },
    // 8. Chat-Based Financial Instructions (MEDIUM, +8 pts)
    {
        id: "CHAT_APP_PAYMENT_CHANNEL",
        regex: /\b(?:contact|send|message|reach|pay|wire|text)\b[^\n\r.!?]{0,50}\b(?:whatsapp|telegram|wechat)\b|\b(?:whatsapp|telegram)\s*(?:payment|fee|charge|channel|group|coordinator|support|agent|director|admin)\b/i,
        title: "Off-Platform Communication (WhatsApp / Telegram)",
        severity: "MEDIUM",
        status: "SUSPICIOUS",
        description: "Directing applicants to chat apps for payment instructions bypasses institutional record-keeping.",
        scoreContribution: 8,
        rawPoints: 8,
        limitations: "Some regional programs communicate via messaging apps, but financial demands over chat are high risk.",
    },
    // 9. Rupee amount needed to activate or release an award
    {
        id: "AMOUNT_TO_ACTIVATE_AWARD",
        regex: /(?:\brs\.?|\binr\b|₹)\s*\d[\d,]*[^\n]{0,40}?\b(?:needed|required|payable|must be paid|to be paid)\b[^\n]{0,20}?\bto\s+(?:activate|release|claim|unlock|confirm|process|receive)\b/i,
        title: "Amount Demanded to Release an Award",
        severity: "HIGH",
        status: "SUSPICIOUS",
        description: "The text says a sum of money is needed before the award can be activated or released.",
        scoreContribution: 12,
        rawPoints: 12,
        limitations: "Pattern based. Check the demand with the official sponsor.",
    },
    // 10. A UPI ID printed with "UPI:" OR tied to payment in the same clause (normal emails with a dot domain never match)
    {
        id: "UPI_ID_PAYMENT_REQUEST",
        matchClause: (clause) => {
            const explicit = clause.match(UPI_PREFIX_REGEX);
            if (explicit)
                return explicit;
            if (!PAYMENT_CONTEXT_IN_CLAUSE.test(clause))
                return null;
            return clause.match(UPI_HANDLE_NO_DOT_REGEX);
        },
        title: "Direct UPI ID in Announcement",
        severity: "HIGH",
        status: "SUSPICIOUS",
        description: "The announcement gives a UPI ID, which is used to collect money.",
        scoreContribution: 12,
        rawPoints: 12,
        limitations: "A UPI ID alone does not prove fraud, but scholarships do not collect money from applicants.",
    },
    // 11. Hindi written in English letters, supporting both "499 rupaye" and "rupaye 499"
    {
        id: "ROMAN_HINDI_PAYMENT_DEMAND",
        regex: /(?:\b\d[\d,]*\s*(?:rupaye|rupay|rupees|rs)\b|\b(?:rupaye|rupay|rupees|rs\.?)\s*\d[\d,]*\b)[^\n]{0,35}?\b(?:jama\s+(?:kar\w*|kijiye)|bhej(?:ein|en|iye|o)|bhar(?:ein|en|iye)|dena|dijiye|pay\s+karein)\b/i,
        title: "Payment Demand (Hindi in English letters)",
        severity: "HIGH",
        status: "SUSPICIOUS",
        description: "The text asks the reader to deposit or send a sum of money.",
        scoreContribution: 12,
        rawPoints: 12,
        limitations: "Covers only a few common Hinglish phrases.",
    },
    // 12. Devanagari Hindi payment demands (marked for language review)
    {
        id: "DEVANAGARI_HINDI_PAYMENT_DEMAND",
        regex: /(?:(?:₹|रुपये|रुपए|रु\.?)\s*[\d०-९,]+|[\d०-९,]+\s*(?:रुपये|रुपए|रु\.?)|(?:प्रोसेसिंग|आवेदन|पंजीकरण|रजिस्ट्रेशन|प्रक्रिया)\s*(?:शुल्क|फीस))[^\n।]{0,45}?(?:जमा\s*कर|भुगतान\s*कर|भेज|देने\s*होंगे|देना\s*होगा|दें|भर)/i,
        title: "Payment Demand (Devanagari Hindi)",
        severity: "HIGH",
        status: "SUSPICIOUS",
        description: "Detected a Hindi request to deposit or pay money or processing fees.",
        scoreContribution: 12,
        rawPoints: 12,
        limitations: "Pattern-based Hindi phrasing check.",
    },
    // 13. Odia payment demands (marked for language review)
    {
        id: "ODIA_PAYMENT_DEMAND",
        regex: /(?:(?:₹|ଟଙ୍କା)\s*[\d୦-୯,]+|[\d୦-୯,]+\s*ଟଙ୍କା|(?:ଆବେଦନ|ପ୍ରୋସେସିଂ|ପଞ୍ଜୀକରଣ)\s*(?:ଶୁଳ୍କ|ଫି|ଦେୟ))[^\n।]{0,45}?(?:ଜମା\s*କର|ପୈଠ\s*କର|ପଠା|ଦିଅନ୍ତୁ|ଦେବାକୁ)/i,
        title: "Payment Demand (Odia)",
        severity: "HIGH",
        status: "SUSPICIOUS",
        description: "Detected an Odia request to deposit or pay money or application fees.",
        scoreContribution: 12,
        rawPoints: 12,
        limitations: "Pattern-based Odia phrasing check.",
    },
];

/**
 * Checks if a matched keyword in a clause is negated in English, Hindi, or Odia.
 */
function isNegated(clause, matchIndex) {
    const prefix = clause.slice(Math.max(0, matchIndex - 25), matchIndex).toLowerCase();
    if (/\b(no|never|without|zero|free\s+of|not|neither)\b|n't\b/.test(prefix)) {
        return true;
    }
    if (/(?:नहीं|(?:^|\s)न(?:\s|$)|मत|निःशुल्क|निशुल्क|मुफ्त)/.test(clause)) {
        return true;
    }
    if (/(?:ନାହିଁ|ନୁହେଁ|ମାଗଣା)/.test(clause)) {
        return true;
    }
    return false;
}

/**
 * Returns the first match in any clause that is not negated.
 */
function findDemand(clauses, pattern) {
    for (const clause of clauses) {
        const match = pattern.matchClause ? pattern.matchClause(clause) : clause.match(pattern.regex);
        if (match && !isNegated(clause, match.index ?? 0)) {
            return { match, clause };
        }
    }
    return null;
}

/**
 * Analyzes text for advance-fee requests, tax clearance traps, and payment channels.
 */
export function analyzePaymentDemands(text) {
    const flags = [];
    const evidence = [];
    let rawScore = 0;
    const content = text || "";
    const clauses = splitIntoClauses(content);

    for (const pattern of PAYMENT_PATTERNS) {
        // Negative statements ("no application fee") are skipped inside findDemand
        const found = findDemand(clauses, pattern);
        if (found) {
            const matchedSnippet = found.match[0];
            const snippetContext = "..." + found.clause + "...";

            flags.push({
                id: pattern.id,
                ruleId: pattern.id,
                category: "PAYMENT",
                severity: pattern.severity,
                status: pattern.status,
                title: pattern.title,
                description: pattern.description,
                evidence: `Matched: "${matchedSnippet}" in "${snippetContext}"`,
                scoreContribution: pattern.scoreContribution,
                limitations: pattern.limitations,
            });
            evidence.push(`Found payment indicator: "${matchedSnippet}"`);
            rawScore += pattern.rawPoints;
        }
    }

    // Explicit positive signal check: "no application fee", "completely free", "zero processing fee"
    const freeSignals = /\b(no\s*(?:application|processing|registration)?\s*fees?|zero\s*processing\s*fees?|completely\s*free|free\s*of\s*charge|never\s*asks?\s*for\s*(?:money|payment|fees?))\b/i;
    if (freeSignals.test(content) && rawScore === 0) {
        evidence.push("Text explicitly confirms that applications are free with zero fees.");
    }

    return {
        analyzerName: "Payment Demand Analyzer",
        rawScore,
        score: Math.min(100, rawScore),
        maxContribution: 25,
        scoreContribution: Math.min(25, rawScore),
        flags,
        evidence,
        feeDetected: flags.some((f) => f.status === "SUSPICIOUS"),
        details: {
            flagsTriggered: flags.length,
            hasCriticalPaymentFlag: flags.some((f) => f.severity === "CRITICAL"),
        },
    };
}
