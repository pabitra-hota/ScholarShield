import * as net from "net";
import legitScholarships from "../data/legit-scholarships.json";
import { ACCREDITED_ORGS, isAuthenticGovTld } from "../data/accredited-orgs";

/**
 * Free-mail, link-shortener, form builder, and shared hosting platforms that must NEVER
 * link independent scans by hostname alone. (A full email like user@gmail.com CAN link.)
 */
export const SHARED_HOST_DOMAINS = new Set([
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "yahoo.in",
    "outlook.com", "hotmail.com", "live.com", "msn.com",
    "proton.me", "protonmail.com", "icloud.com", "me.com", "aol.com",
    "rediffmail.com", "zoho.com", "yandex.com", "gmx.com", "mail.com", "tutanota.com",
    "forms.gle", "docs.google.com", "drive.google.com", "sites.google.com", "mail.google.com", "google.com",
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "is.gd", "buff.ly", "shorturl.at", "cutt.ly", "linktr.ee",
    "typeform.com", "jotform.com", "surveymonkey.com",
    "wixsite.com", "blogspot.com", "wordpress.com", "weebly.com", "carrd.co", "notion.site",
    "github.io", "netlify.app", "vercel.app", "pages.dev", "herokuapp.com", "glitch.me",
    "wa.me", "api.whatsapp.com", "chat.whatsapp.com", "whatsapp.com",
    "t.me", "telegram.me", "telegram.org",
    "instagram.com", "facebook.com", "fb.com", "youtube.com", "youtu.be", "linkedin.com", "twitter.com", "x.com",
    "example.com", "example.org", "example.net", "localhost",
]);

/** Known Indian UPI PSP handle suffixes (no dots). */
export const KNOWN_UPI_HANDLES = new Set([
    "okaxis", "okicici", "okhdfcbank", "oksbi", "ybl", "ibl", "axl",
    "paytm", "ptyes", "ptaxis", "pthdfc", "ptsbi", "upi",
    "icici", "sbi", "hdfcbank", "axisbank", "kotak", "apl", "rapl", "fbl",
    "jio", "airtel", "indus", "federal", "barodampay", "pnb", "boi", "cnrb",
    "unionbank", "postbank", "fam", "slice", "jupiteraxis", "freecharge",
    "ikwik", "pingpay", "abfspay", "timecosmos", "waicici", "wahdfcbank",
    "wasbi", "waaxis", "payu", "bandhan", "aubank", "hsbc", "citi", "scb",
]);

const IGNORED_FILE_EXTENSIONS = new Set([
    "pdf", "png", "jpg", "jpeg", "gif", "webp", "svg",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "html", "htm", "php", "asp", "jsp", "js", "css", "json", "txt", "csv",
]);

const OFFICIAL_DOMAIN_SET = buildOfficialDomainSet();

function buildOfficialDomainSet() {
    const set = new Set([
        "fulbrightprogram.org", "fulbrightonline.org", "state.gov",
        "chevening.org", "fcdo.gov.uk", "gov.uk",
        "daad.de", "mext.go.jp", "europa.eu",
        "rhodeshouse.ox.ac.uk", "ox.ac.uk",
        "gatescambridge.org", "cam.ac.uk",
        "schwarzmanscholars.org", "tsinghua.edu.cn",
        "stipendiumhungaricum.hu", "turkiyeburslari.gov.tr",
        "scholarships.gov.in", "nsp.gov.in",
        "tatatrusts.org", "reliancefoundation.org",
        "aicte-india.org", "ugc.gov.in", "ugc.ac.in", "pmeat.gov.bd",
    ]);

    for (const item of legitScholarships) {
        if (item.officialDomain) {
            set.add(item.officialDomain.toLowerCase().trim().replace(/^www\./, ""));
        }
        if (item.officialUrl) {
            try {
                const host = new URL(item.officialUrl).hostname.toLowerCase().replace(/^www\./, "");
                if (host)
                    set.add(host);
            }
            catch {
                // ignore malformed URL
            }
        }
    }

    for (const org of ACCREDITED_ORGS) {
        for (const d of org.domains || []) {
            set.add(d.toLowerCase().trim().replace(/^www\./, ""));
        }
    }

    return set;
}

function matchesDomainSet(cleanDomain, domainSet) {
    if (!cleanDomain)
        return false;
    if (domainSet.has(cleanDomain))
        return true;
    for (const entry of domainSet) {
        if (cleanDomain.endsWith(`.${entry}`))
            return true;
    }
    return false;
}

/**
 * Checks if a normalized hostname belongs to an official/whitelisted scholarship sponsor
 * or a restricted government/academic TLD (.gov, .edu, .ac.*, .gov.*).
 */
export function isOfficialOrWhitelistedDomain(domain) {
    const clean = normalizeDomain(domain, { allowOfficial: true });
    if (!clean)
        return false;
    if (isAuthenticGovTld(clean))
        return true;
    return matchesDomainSet(clean, OFFICIAL_DOMAIN_SET);
}

/**
 * Checks if a normalized hostname is a shared/free host (gmail.com, forms.gle, bit.ly, etc.).
 */
export function isSharedHostDomain(domain) {
    const clean = normalizeDomain(domain, { allowShared: true });
    if (!clean)
        return false;
    return matchesDomainSet(clean, SHARED_HOST_DOMAINS);
}

/**
 * Normalizes a URL, host, or domain name to lowercase without "www." or port.
 * Returns null if the value is invalid, an IP, localhost, or a file extension.
 */
export function normalizeDomain(input) {
    if (!input || typeof input !== "string")
        return null;
    let candidate = input.trim().toLowerCase();
    if (!candidate)
        return null;

    if (candidate.startsWith("http://") || candidate.startsWith("https://")) {
        try {
            candidate = new URL(candidate).hostname.toLowerCase();
        }
        catch {
            return null;
        }
    }
    else {
        candidate = candidate.split("/")[0].split("?")[0].split("#")[0];
    }

    candidate = candidate.replace(/:\d+$/, "").replace(/^www\./, "").replace(/\.+$/, "");
    if (!candidate || candidate.length > 253 || !candidate.includes("."))
        return null;
    if (net.isIP(candidate) !== 0)
        return null;
    if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(candidate))
        return null;

    const ext = candidate.split(".").pop();
    if (!ext || IGNORED_FILE_EXTENSIONS.has(ext))
        return null;

    return candidate;
}

/**
 * Normalizes an Indian mobile phone number into E.164 "+91XXXXXXXXXX".
 * Returns null for non-Indian country codes, numbers starting < 6, or non-phone numbers.
 */
export function normalizeIndianPhone(input) {
    if (!input || typeof input !== "string")
        return null;
    const trimmed = input.trim();
    if (!trimmed)
        return null;

    // Reject foreign international country codes (+1, +44, +234, etc.)
    if (trimmed.startsWith("+") && !/^\+91(?:[\s.-]|\d)/.test(trimmed))
        return null;
    if (trimmed.startsWith("00") && !trimmed.startsWith("0091"))
        return null;

    let digits = trimmed.replace(/\D/g, "");
    if (digits.startsWith("0091")) {
        digits = digits.slice(2);
    }

    let local = null;
    if (digits.length === 12 && digits.startsWith("91")) {
        local = digits.slice(2);
    }
    else if (digits.length === 11 && digits.startsWith("0")) {
        local = digits.slice(1);
    }
    else if (digits.length === 10 && !trimmed.startsWith("+")) {
        local = digits;
    }

    if (!local || !/^[6-9]\d{9}$/.test(local))
        return null;
    return `+91${local}`;
}

/**
 * Extracts and normalizes Indian UPI handles without confusing them with emails.
 */
export function extractUpiIds(text) {
    if (!text || typeof text !== "string")
        return [];
    const results = new Map();
    const regex = /(?<![a-zA-Z0-9._%+-])([a-zA-Z0-9][a-zA-Z0-9._-]{1,64})@([a-zA-Z][a-zA-Z0-9]{1,24})(?![a-zA-Z0-9-]*\.[a-zA-Z0-9])/g;
    let match;
    while ((match = regex.exec(text)) !== null) {
        const local = match[1].toLowerCase();
        const psp = match[2].toLowerCase();
        const preceding = text.slice(Math.max(0, match.index - 50), match.index).toLowerCase();
        const hasUpiOrPaymentContext = /\b(?:upi|vpa|bhim|gpay|phonepe|paytm|pay|send|transfer|rs\.?|inr|fee|deposit|jama)\b|₹/.test(preceding);
        if (!KNOWN_UPI_HANDLES.has(psp) && !hasUpiOrPaymentContext)
            continue;

        const normalized = `${local}@${psp}`;
        if (!results.has(normalized)) {
            results.set(normalized, { type: "UPI", value: normalized, rawMatch: match[0] });
        }
    }
    return Array.from(results.values());
}

/**
 * Extracts and normalizes non-official email addresses (including free webmail like gmail.com).
 */
export function extractEmails(text, extraEmails = []) {
    const results = new Map();
    const regex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
    const candidates = [];

    if (typeof text === "string" && text.length > 0) {
        let m;
        while ((m = regex.exec(text)) !== null) {
            candidates.push(m[0]);
        }
    }
    if (Array.isArray(extraEmails)) {
        candidates.push(...extraEmails);
    }

    for (const raw of candidates) {
        if (!raw || typeof raw !== "string")
            continue;
        const normalized = raw.trim().toLowerCase();
        const parts = normalized.split("@");
        if (parts.length !== 2)
            continue;
        const domainPart = normalizeDomain(parts[1]);
        if (!domainPart)
            continue;
        if (["example.com", "example.org", "example.net", "test.com", "localhost"].includes(domainPart))
            continue;
        if (isOfficialOrWhitelistedDomain(domainPart))
            continue;

        const cleanEmail = `${parts[0]}@${domainPart}`;
        if (!results.has(cleanEmail)) {
            results.set(cleanEmail, { type: "EMAIL", value: cleanEmail, domain: domainPart, rawMatch: raw });
        }
    }

    return Array.from(results.values());
}

/**
 * Extracts and normalizes Indian phone numbers from text and messaging links.
 */
export function extractIndianPhones(text, extraUrls = []) {
    const results = new Map();
    const sources = [typeof text === "string" ? text : "", ...(Array.isArray(extraUrls) ? extraUrls : [])].filter(Boolean);
    const fullText = sources.join("\n");

    const addCandidate = (raw) => {
        const normalized = normalizeIndianPhone(raw);
        if (normalized && !results.has(normalized)) {
            results.set(normalized, { type: "PHONE", value: normalized, rawMatch: raw.trim() });
        }
    };

    // 1. WhatsApp / tel deep links
    const linkPhoneRegex = /(?:wa\.me\/|whatsapp\.com\/send\?[^#\s]*phone=|tel:)(\+?\d[\d\s.-]{8,16}\d)/gi;
    let m;
    while ((m = linkPhoneRegex.exec(fullText)) !== null) {
        addCandidate(m[1]);
    }

    // 2. General phone numbers in prose
    const proseRegex = /(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,5}\)?[\s.-]?){1,4}\d{3,6}(?!\d)/g;
    while ((m = proseRegex.exec(fullText)) !== null) {
        const preceding = fullText.slice(Math.max(0, m.index - 4), m.index);
        if (/[₹$€£]/.test(preceding))
            continue;
        addCandidate(m[0]);
    }

    return Array.from(results.values());
}

/**
 * Extracts normalized external domains while ignoring official domains and shared hosts.
 */
export function extractDomains({ url, domain, text, outboundLinks = [], extractedEmails = [] }) {
    const results = new Map();
    const candidates = [];

    if (domain)
        candidates.push(domain);
    if (url)
        candidates.push(url);
    if (Array.isArray(outboundLinks))
        candidates.push(...outboundLinks);

    if (typeof text === "string" && text.length > 0) {
        const urlRegex = /(?:https?:\/\/|www\.)[^\s<>"')\]\}]+/gi;
        let m;
        while ((m = urlRegex.exec(text)) !== null) {
            candidates.push(m[0]);
        }
    }

    // Custom (non-free-mail) email domains also count as identifying domains
    for (const emailItem of extractedEmails) {
        if (emailItem.domain) {
            candidates.push(emailItem.domain);
        }
    }

    for (const raw of candidates) {
        const clean = normalizeDomain(raw);
        if (!clean)
            continue;
        if (isOfficialOrWhitelistedDomain(clean))
            continue;
        if (isSharedHostDomain(clean))
            continue;
        if (!results.has(clean)) {
            results.set(clean, { type: "DOMAIN", value: clean, rawMatch: String(raw) });
        }
    }

    return Array.from(results.values());
}

/**
 * Extracts and normalizes all Scam DNA identifiers (UPI, PHONE, EMAIL, DOMAIN).
 */
export function extractScamIdentifiers(input = {}) {
    const text = input.text || "";
    const extraUrls = [...(input.outboundLinks || []), ...(input.url ? [input.url] : [])];

    const upis = extractUpiIds(text);
    const emails = extractEmails(text, input.contactEmails || []);
    const phones = extractIndianPhones(text, extraUrls);
    const domains = extractDomains({
        url: input.url,
        domain: input.domain,
        text,
        outboundLinks: input.outboundLinks || [],
        extractedEmails: emails,
    });

    const combined = [
        ...upis,
        ...phones,
        ...emails.map(({ type, value, rawMatch }) => ({ type, value, rawMatch })),
        ...domains,
    ];

    const unique = new Map();
    for (const item of combined) {
        const key = `${item.type}:${item.value}`;
        if (!unique.has(key)) {
            unique.set(key, item);
        }
    }
    return Array.from(unique.values());
}

