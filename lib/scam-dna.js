import crypto from "crypto";
import legitScholarships from "./data/legit-scholarships.json";
import { ACCREDITED_ORGS, isAuthenticGovTld } from "./data/accredited-orgs";
import {
    tokenizeText,
    generateShingles,
    calculateJaccardSimilarity,
} from "./analyzers/copied-content-analyzer";

// Free webmail domains should be captured as part of EMAIL identifiers, not as standalone DOMAIN links
const FREE_EMAIL_DOMAINS = new Set([
    "gmail.com",
    "yahoo.com",
    "hotmail.com",
    "outlook.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "mail.com",
    "zoho.com",
    "yandex.com",
    "icloud.com",
    "rediffmail.com",
    "live.com",
]);

// Build a normalized list of official whitelisted domains once
const OFFICIAL_DOMAINS = (() => {
    const set = new Set();
    for (const item of legitScholarships) {
        if (item.officialDomain) {
            set.add(item.officialDomain.toLowerCase().replace(/^www\./, ""));
        }
        if (item.officialUrl) {
            try {
                const host = new URL(item.officialUrl).hostname.toLowerCase().replace(/^www\./, "");
                if (host) set.add(host);
            } catch {
                // ignore malformed URL in static JSON
            }
        }
    }
    for (const org of ACCREDITED_ORGS) {
        for (const d of org.domains || []) {
            set.add(d.toLowerCase().replace(/^www\./, ""));
        }
    }
    return Array.from(set);
})();

/**
 * Checks whether a domain belongs to an official or whitelisted scholarship provider.
 */
export function isOfficialOrWhitelistedDomain(rawDomain) {
    if (!rawDomain) return false;
    const domain = rawDomain.toLowerCase().trim().replace(/^www\./, "");
    if (!domain) return false;
    if (isAuthenticGovTld(domain)) return true;
    return OFFICIAL_DOMAINS.some((official) => domain === official || domain.endsWith("." + official));
}

/**
 * Normalizes a phone number string. Returns null if not a valid phone-like number.
 * Normalizes Indian numbers (+91 / 91 / leading 0 + 10 digits starting with 6-9) to 10 digits.
 */
export function normalizePhoneNumber(raw) {
    if (!raw) return null;
    const trimmed = raw.trim();
    const digits = trimmed.replace(/\D/g, "");
    if (digits.length < 10 || digits.length > 15) return null;
    // Reject repeated identical digits like 0000000000
    if (/^(\d)\1+$/.test(digits)) return null;

    // Normalize Indian 10-digit mobile numbers across +91 / 91 / 0 prefixes
    if (digits.length === 10 && /^[6-9]/.test(digits)) {
        return digits;
    }
    if (digits.length === 11 && digits.startsWith("0") && /^[6-9]/.test(digits.slice(1))) {
        return digits.slice(1);
    }
    if (digits.length === 12 && digits.startsWith("91") && /^[6-9]/.test(digits.slice(2))) {
        return digits.slice(2);
    }

    if (trimmed.startsWith("+")) {
        return `+${digits}`;
    }
    return digits;
}

/**
 * Masks a normalized phone number (for example 9876543210 -> 98xxxxxx10).
 */
export function maskPhoneNumber(value) {
    if (!value) return "";
    const hasPlus = value.startsWith("+");
    const digits = value.replace(/\D/g, "");
    if (digits.length <= 4) return "xxxx";
    if (digits.length === 10 && !hasPlus) {
        return `${digits.slice(0, 2)}${"x".repeat(6)}${digits.slice(-2)}`;
    }
    const prefixLen = hasPlus ? 3 : 2;
    const maskLen = Math.max(4, digits.length - prefixLen - 2);
    return `${hasPlus ? "+" : ""}${digits.slice(0, prefixLen)}${"x".repeat(maskLen)}${digits.slice(-2)}`;
}

/**
 * Masks the local part of a UPI ID or email (for example demo-grant@okaxis -> de***t@okaxis).
 */
export function maskAtIdentifier(value) {
    if (!value || !value.includes("@")) return value || "";
    const [local, domain] = value.split("@");
    if (!local) return `***@${domain}`;
    if (local.length <= 2) {
        return `${local[0]}***@${domain}`;
    }
    if (local.length <= 4) {
        return `${local.slice(0, 2)}***@${domain}`;
    }
    return `${local.slice(0, 2)}***${local.slice(-1)}@${domain}`;
}

/**
 * Returns the masked display string for any identifier type.
 */
export function maskIdentifier(type, value) {
    if (type === "PHONE") return maskPhoneNumber(value);
    if (type === "UPI" || type === "EMAIL") return maskAtIdentifier(value);
    return value;
}

/**
 * Masks any phone numbers, UPI IDs, and emails found inside a text string.
 */
export function maskTextIdentifiers(text) {
    if (!text) return "";
    // 1. Mask @-tokens (both emails and UPI IDs)
    let masked = text.replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+/g, (token) => {
        const clean = token.replace(/[.,;:!?)]+$/, "");
        const trailing = token.slice(clean.length);
        return maskAtIdentifier(clean.toLowerCase()) + trailing;
    });
    // 2. Mask phone-like digit groups (not currency amounts)
    masked = masked.replace(/(?<![₹$€£\d])(?:\+?\d[\d\s().-]{8,17}\d)(?!\d)/g, (candidate) => {
        const norm = normalizePhoneNumber(candidate);
        if (!norm) return candidate;
        return maskPhoneNumber(norm);
    });
    return masked;
}

/**
 * Computes a stable SHA-256 hash of normalized URL + full text for duplicate detection.
 */
export function computeContentHash({ url = "", text = "" }) {
    const normUrl = (url || "").trim().toLowerCase().replace(/\/+$/, "");
    const normText = (text || "").trim().replace(/\s+/g, " ").toLowerCase();
    return crypto.createHash("sha256").update(`${normUrl}\n${normText}`).digest("hex");
}

/**
 * Computes 3-gram Jaccard similarity between two texts, reusing copied-content helpers.
 */
export function computeTextSimilarity(textA, textB) {
    const tokensA = tokenizeText(textA);
    const tokensB = tokenizeText(textB);
    if (tokensA.length < 3 || tokensB.length < 3) {
        return 0;
    }
    const shinglesA = generateShingles(tokensA, 3);
    const shinglesB = generateShingles(tokensB, 3);
    return calculateJaccardSimilarity(shinglesA, shinglesB);
}

/**
 * Pure extraction of UPI IDs, normalized phone numbers, emails, and domains
 * from the full combined text (before 5000-char DB truncation) and submitted URL.
 * Official / whitelisted domains and emails on those domains are ignored.
 */
export function extractIdentifiers({ url = "", domain = "", text = "" }) {
    const found = new Map();
    const add = (type, value) => {
        if (!value) return;
        const key = `${type}:${value}`;
        if (!found.has(key)) {
            found.set(key, {
                type,
                value,
                maskedValue: maskIdentifier(type, value),
            });
        }
    };

    const fullText = text || "";

    // 1. Extract @-tokens and separate EMAIL (has dot in domain) vs UPI (no dot after @)
    const atTokens = fullText.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+/g) || [];
    for (const rawToken of atTokens) {
        const token = rawToken.replace(/[.,;:!?)]+$/, "").toLowerCase();
        const parts = token.split("@");
        if (parts.length !== 2) continue;
        const [local, right] = parts;
        if (!local || !right) continue;

        if (/^[a-z0-9.-]+\.[a-z]{2,}$/.test(right)) {
            // Email address
            if (!isOfficialOrWhitelistedDomain(right)) {
                add("EMAIL", token);
            }
        } else if (/^[a-z0-9]{2,20}$/.test(right)) {
            // UPI handle (for example demo-grant@okaxis)
            add("UPI", token);
        }
    }

    // 2. Extract phone numbers (skip currency amounts preceded by currency symbols or Rs/INR)
    const phoneRegex = /(?<![₹$€£\d])(?:\+?\d[\d\s().-]{8,17}\d)(?!\d)/g;
    let match;
    while ((match = phoneRegex.exec(fullText)) !== null) {
        const before = fullText.slice(Math.max(0, match.index - 8), match.index).toLowerCase();
        if (/\b(?:rs\.?|inr)\s*$/.test(before)) continue;
        const norm = normalizePhoneNumber(match[0]);
        if (norm) {
            add("PHONE", norm);
        }
    }

    // 3. Extract domains from explicit url/domain and URLs inside text
    const candidateDomains = new Set();
    if (domain) {
        candidateDomains.add(domain.toLowerCase().trim().replace(/^www\./, "").split(":")[0]);
    }
    if (url) {
        try {
            const parsed = new URL(url);
            candidateDomains.add(parsed.hostname.toLowerCase().replace(/^www\./, ""));
        } catch {
            // ignore invalid URL
        }
    }

    const urlMatches = fullText.match(/https?:\/\/([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/gi) || [];
    for (const u of urlMatches) {
        try {
            const host = new URL(u).hostname.toLowerCase().replace(/^www\./, "");
            if (host) candidateDomains.add(host);
        } catch {
            // ignore
        }
    }

    // Also detect bare domain references in text (excluding @email domains)
    const bareDomainRegex = /(?<![a-zA-Z0-9._%+-]@)(?<![@/])\b([a-z0-9-]{2,}(?:\.[a-z0-9-]{2,})*\.(?:com|org|net|xyz|top|click|info|biz|icu|loan|site|club|cc|in|co\.in|org\.in|ac\.in|gov\.in|uk|de|eu|bd))\b/gi;
    while ((match = bareDomainRegex.exec(fullText)) !== null) {
        const d = match[1].toLowerCase().replace(/^www\./, "");
        if (d) candidateDomains.add(d);
    }

    for (const d of candidateDomains) {
        if (!d || FREE_EMAIL_DOMAINS.has(d) || isOfficialOrWhitelistedDomain(d)) {
            continue;
        }
        add("DOMAIN", d);
    }

    return Array.from(found.values());
}

export const IDENTIFIER_LABELS = {
    UPI: "UPI ID",
    PHONE: "phone number",
    EMAIL: "email",
    DOMAIN: "domain",
};

