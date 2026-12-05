const EMAIL_REGEX = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
const UPI_REGEX = /\b[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,20}\b(?!\.[a-zA-Z])/g;
const PHONE_REGEX = /(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{2,5}\)?[\s.-]?){2,4}\d{2,5}/g;

/**
 * Masks an email address while keeping the domain visible (e.g. "gr***@scam.org").
 */
export function maskEmail(email) {
    if (!email || typeof email !== "string")
        return "";
    const parts = email.trim().split("@");
    if (parts.length !== 2)
        return "***";
    const [local, domain] = parts;
    const prefix = local.length <= 2 ? local.slice(0, 1) : local.slice(0, 2);
    return `${prefix}***@${domain}`;
}

/**
 * Masks a UPI ID while keeping the provider handle readable (e.g. "gr***@okaxis").
 */
export function maskUpiId(upi) {
    if (!upi || typeof upi !== "string")
        return "";
    const parts = upi.trim().split("@");
    if (parts.length !== 2)
        return "***";
    const [handle, bank] = parts;
    const prefix = handle.length <= 2 ? handle.slice(0, 1) : handle.slice(0, 2);
    return `${prefix}***@${bank}`;
}

/**
 * Masks a phone number, keeping only leading/trailing digits (e.g. "+91 98xxxxxx10").
 */
export function maskPhone(phone) {
    if (!phone || typeof phone !== "string")
        return "";
    const digits = phone.replace(/\D/g, "");
    if (digits.length < 7 || digits.length > 15) {
        return phone;
    }
    const trimmed = phone.trim();
    const hasPlus = trimmed.startsWith("+");
    if (digits.length > 10 && digits.length <= 13) {
        const cc = digits.slice(0, digits.length - 10);
        const local = digits.slice(-10);
        const maskedLocal = `${local.slice(0, 2)}${"x".repeat(6)}${local.slice(-2)}`;
        return `${hasPlus ? "+" : ""}${cc} ${maskedLocal}`;
    }
    const middleLen = Math.max(3, digits.length - 4);
    const masked = `${digits.slice(0, 2)}${"x".repeat(middleLen)}${digits.slice(-2)}`;
    return hasPlus ? `+${masked}` : masked;
}

/**
 * Masks emails, UPI IDs, and phone numbers embedded inside display text.
 */
export function maskTextIdentifiers(text) {
    if (!text || typeof text !== "string")
        return text;
    let out = text.replace(EMAIL_REGEX, (m) => maskEmail(m));
    out = out.replace(UPI_REGEX, (m) => maskUpiId(m));
    out = out.replace(PHONE_REGEX, (m) => {
        const digits = m.replace(/\D/g, "");
        if (digits.length < 7 || digits.length > 15)
            return m;
        // Avoid masking decimals like 0.05 or plain comma-formatted amounts
        if (/^\d+\.\d+$/.test(m.trim()))
            return m;
        return maskPhone(m);
    });
    return out;
}

function maskFlag(flag) {
    if (!flag || typeof flag !== "object")
        return flag;
    return {
        ...flag,
        title: maskTextIdentifiers(flag.title),
        description: maskTextIdentifiers(flag.description),
        evidence: maskTextIdentifiers(flag.evidence),
    };
}

function maskUnknown(value) {
    if (typeof value === "string")
        return maskTextIdentifiers(value);
    if (Array.isArray(value))
        return value.map(maskUnknown);
    if (value && typeof value === "object") {
        const copy = {};
        for (const [k, v] of Object.entries(value)) {
            copy[k] = maskUnknown(v);
        }
        return copy;
    }
    return value;
}

function maskAnalyzerResults(analyzerResults) {
    if (!analyzerResults || typeof analyzerResults !== "object")
        return analyzerResults;
    const masked = {};
    for (const [key, res] of Object.entries(analyzerResults)) {
        if (!res || typeof res !== "object") {
            masked[key] = res;
            continue;
        }
        masked[key] = {
            ...res,
            flags: Array.isArray(res.flags) ? res.flags.map(maskFlag) : res.flags,
            evidence: Array.isArray(res.evidence) ? res.evidence.map(maskTextIdentifiers) : res.evidence,
            details: res.details ? maskUnknown(res.details) : res.details,
        };
    }
    return masked;
}

/**
 * Sanitizes a full ScanReport object before passing it to client components or API callers.
 * Non-admins never receive rawText or unmasked emails, phone numbers, or UPI IDs.
 */
export function sanitizeScanReportForViewer(report, isAdmin) {
    if (!report || isAdmin)
        return report;
    const meta = report.metadata && typeof report.metadata === "object"
        ? {
            ...report.metadata,
            title: maskTextIdentifiers(report.metadata.title),
            contactEmails: Array.isArray(report.metadata.contactEmails)
                ? report.metadata.contactEmails.map(maskEmail)
                : [],
        }
        : {};
    const cleanBase = { ...report };
    delete cleanBase.dnaMatchInfo;
    delete cleanBase.identifiers;
    delete cleanBase.scamFamily;
    return {
        ...cleanBase,
        title: maskTextIdentifiers(report.title),
        summary: maskTextIdentifiers(report.summary),
        rawText: null,
        topReasons: Array.isArray(report.topReasons)
            ? report.topReasons.map(maskTextIdentifiers)
            : [],
        flags: Array.isArray(report.flags) ? report.flags.map(maskFlag) : [],
        analyzerResults: maskAnalyzerResults(report.analyzerResults),
        metadata: meta,
    };
}

/**
 * Sanitizes an in-memory risk analysis payload (from POST /api/analyze) for non-admins.
 */
export function sanitizeAnalysisForViewer(analysis, isAdmin) {
    if (!analysis || isAdmin)
        return analysis;
    const meta = analysis.metadata && typeof analysis.metadata === "object"
        ? {
            ...analysis.metadata,
            title: maskTextIdentifiers(analysis.metadata.title),
            contactEmails: Array.isArray(analysis.metadata.contactEmails)
                ? analysis.metadata.contactEmails.map(maskEmail)
                : [],
        }
        : {};
    return {
        ...analysis,
        summary: maskTextIdentifiers(analysis.summary),
        topReasons: Array.isArray(analysis.topReasons)
            ? analysis.topReasons.map(maskTextIdentifiers)
            : [],
        findings: Array.isArray(analysis.findings) ? analysis.findings.map(maskFlag) : [],
        trustIndicators: Array.isArray(analysis.trustIndicators) ? analysis.trustIndicators.map(maskFlag) : [],
        inconclusiveChecks: Array.isArray(analysis.inconclusiveChecks) ? analysis.inconclusiveChecks.map(maskFlag) : [],
        allFlags: Array.isArray(analysis.allFlags) ? analysis.allFlags.map(maskFlag) : [],
        analyzerResults: maskAnalyzerResults(analysis.analyzerResults),
        metadata: meta,
    };
}

/**
 * Sanitizes a summary list item for /dashboard and GET /api/reports.
 */
export function sanitizeReportListItem(item, isAdmin) {
    if (!item || isAdmin)
        return item;
    return {
        ...item,
        title: maskTextIdentifiers(item.title),
        summary: maskTextIdentifiers(item.summary),
        topReasons: Array.isArray(item.topReasons)
            ? item.topReasons.map(maskTextIdentifiers)
            : [],
    };
}

/**
 * Masks a normalized Scam DNA identifier according to its type.
 */
export function maskIdentifierValue(type, value) {
    if (!value || typeof value !== "string")
        return "";
    if (type === "UPI")
        return maskUpiId(value);
    if (type === "EMAIL")
        return maskEmail(value);
    if (type === "PHONE")
        return maskPhone(value);
    if (type === "DOMAIN")
        return value;
    return maskTextIdentifiers(value);
}

/**
 * Sanitizes Scam DNA match data before rendering or returning API JSON.
 * Admins receive raw identifier values; public visitors receive masked identifiers only.
 */
export function sanitizeDnaDataForViewer(dnaData, isAdmin) {
    if (!dnaData || isAdmin)
        return dnaData;

    const rawFamily = dnaData.family;
    const safeFamily = rawFamily && rawFamily.status !== "REJECTED"
        ? {
            id: rawFamily.id,
            slug: rawFamily.slug,
            title: maskTextIdentifiers(rawFamily.title),
            status: rawFamily.status,
            summary: maskTextIdentifiers(rawFamily.summary),
            canViewPublicFamily: rawFamily.status === "APPROVED",
            memberCount: rawFamily.memberCount,
        }
        : null;

    if (rawFamily && rawFamily.status === "REJECTED") {
        return null;
    }

    const maskIdentList = (list) => Array.isArray(list)
        ? list.map((item) => ({
            type: item.type,
            value: maskIdentifierValue(item.type, item.value),
        }))
        : [];

    const maskPeerList = (list) => Array.isArray(list)
        ? list.map((peer) => ({
            id: peer.id,
            title: maskTextIdentifiers(peer.title || "Scholarship Scan"),
            domain: peer.domain || null,
            riskScore: peer.riskScore,
            verdict: peer.verdict,
            createdAt: peer.createdAt,
        }))
        : [];

    return {
        ...dnaData,
        family: safeFamily,
        matchedIdentifiers: maskIdentList(dnaData.matchedIdentifiers),
        extractedIdentifiers: maskIdentList(dnaData.extractedIdentifiers),
        linkedReports: maskPeerList(dnaData.linkedReports),
    };
}
