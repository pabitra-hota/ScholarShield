import { PrismaClient } from "@prisma/client";
import * as fs from "fs";
import * as path from "path";
import { hashPassword } from "../lib/auth";
import { MAX_CONTRIBUTIONS } from "../lib/risk";
import { classifyRiskLevel } from "../lib/types";
const prisma = new PrismaClient();
// Reads a seed password from the environment. There is no default on purpose.
function requirePassword(name) {
    const value = process.env[name];
    if (!value || value.length < 12) {
        throw new Error(`Set ${name} in .env (at least 12 characters) before seeding.`);
    }
    return value;
}
async function main() {
    console.log("🌱 Starting ScholarShield database seed...");
    // Check the passwords first, so nothing is deleted if one is missing
    const adminPassword = requirePassword("SEED_ADMIN_PASSWORD");
    const auditorPassword = requirePassword("SEED_AUDITOR_PASSWORD");
    const studentPassword = requirePassword("SEED_STUDENT_PASSWORD");
    // 1. Seed Legitimate Scholarships
    const legitPath = path.join(process.cwd(), "lib", "data", "legit-scholarships.json");
    const legitDataRaw = fs.readFileSync(legitPath, "utf-8");
    const legitData = JSON.parse(legitDataRaw);
    console.log(`Clearing existing records...`);
    await prisma.scanReport.deleteMany({});
    await prisma.communityReport.deleteMany({});
    await prisma.knownBadDomain.deleteMany({});
    await prisma.legitScholarship.deleteMany({});
    console.log(`Seeding ${legitData.length} verified legitimate scholarships...`);
    for (const item of legitData) {
        await prisma.legitScholarship.create({
            data: {
                id: item.id,
                name: item.name,
                slug: item.slug,
                officialDomain: item.officialDomain.toLowerCase(),
                organization: item.organization,
                country: item.country,
                coverage: item.coverage,
                officialUrl: item.officialUrl,
                description: item.description,
                verified: true,
            },
        });
    }
    // 2. Seed Known Bad Domains
    const badDomains = [
        { domain: "fulbright-grants.xyz", reason: "Impersonating Fulbright Program; demands WhatsApp payment", source: "SEED" },
        { domain: "un-studentmobility.top", reason: "Bogus UN fund demanding Bitcoin/crypto refundable deposit", source: "SEED" },
        { domain: "academic-grant-portal.xyz", reason: "Application fee demand via Western Union", source: "SEED" },
        { domain: "chevening-scholarship-direct.com", reason: "Impersonating Chevening; demands MoneyGram / Apple Gift Cards", source: "SEED" },
        { domain: "student-relief-trust.click", reason: "Phishing for SSN, bank login, and CashApp transfer", source: "SEED" },
        { domain: "erasmus-mundus-eu.org.co", reason: "Fake EU portal asking for Telegram medical insurance fees", source: "SEED" },
        { domain: "commonwealth-fellows.biz", reason: "Demands Western Union / Google Play gift cards", source: "SEED" },
        { domain: "mext-japan-portal.icu", reason: "Direct bank transfer scam targeting Japanese scholarship seekers", source: "SEED" },
        { domain: "worldbank-studentaid.loan", reason: "Crypto clearance fee scam impersonating World Bank", source: "SEED" },
        { domain: "gatescambridge-portal.club", reason: "Phishing passport scans and debit card details", source: "SEED" },
        { domain: "daad-germany-grants.info", reason: "WhatsApp payment scam impersonating DAAD Germany", source: "SEED" },
        { domain: "rotary-goodwill-awards.xyz", reason: "Steam / Amazon gift card fee demand", source: "SEED" },
        { domain: "swiss-scholarships-gov.site", reason: "Telegram payment scam impersonating Swiss Excellence", source: "SEED" },
        { domain: "australia-awards-online.cc", reason: "Free Gmail contact demanding UPI wire fee", source: "SEED" },
        { domain: "techpioneer-grants.click", reason: "CashApp handling charge with 100% guarantee lure", source: "SEED" },
    ];
    console.log(`Seeding ${badDomains.length} known malicious domains...`);
    for (const bad of badDomains) {
        await prisma.knownBadDomain.create({
            data: {
                domain: bad.domain.toLowerCase(),
                reason: bad.reason,
                source: bad.source,
                reportedCount: 3,
            },
        });
    }
    // 3. Seed Sample Community Reports
    console.log("Seeding sample community reports...");
    const communitySamples = [
        {
            url: "https://fulbright-grants.xyz/visa-fast-track",
            domain: "fulbright-grants.xyz",
            orgName: "Fulbright Impersonator",
            scamType: "IMPERSONATION",
            description: "Received an email claiming I won a Fulbright grant with immediate visa clearance if I paid $150 via WhatsApp.",
            evidenceNotes: "WhatsApp number +234-802-991-8822 was provided in the email signature.",
            reporterEmail: "concerned.student@university.edu",
            status: "VERIFIED",
        },
        {
            url: "https://academic-grant-portal.xyz/apply-now",
            domain: "academic-grant-portal.xyz",
            orgName: "Global Academic Excellence Grant",
            scamType: "APPLICATION_FEE",
            description: "Demanded $75 fee via Western Union before review.",
            evidenceNotes: "Sent receipt requesting money transfer to an individual named Mark in Cameroon.",
            reporterEmail: "grad_applicant@gmail.com",
            status: "VERIFIED",
        },
        {
            url: "https://student-relief-trust.click/claim",
            domain: "student-relief-trust.click",
            orgName: "National Student Relief Trust",
            scamType: "IDENTITY_THEFT",
            description: "Website asked for SSN, banking passwords, and CashApp transfer to release grant.",
            evidenceNotes: "Form directly asks for internet banking credentials.",
            reporterEmail: "anon_report@proton.me",
            status: "VERIFIED",
        },
    ];
    for (const cr of communitySamples) {
        await prisma.communityReport.create({
            data: cr,
        });
    }
    // 4. Seed Representative Scan Reports for initial dashboard analytics
    console.log("Seeding representative scan reports for dashboard...");
    const fulbrightFlags = [
        {
            id: "OFFICIAL_DOMAIN_VERIFIED",
            category: "DOMAIN",
            severity: "LOW",
            status: "TRUST",
            title: "Verified Official Domain",
            description: "Domain matches the verified official Fulbright registry.",
            scoreContribution: 0,
        },
        {
            id: "EXPLICIT_FREE_APPLICATION",
            category: "PAYMENT",
            severity: "LOW",
            status: "TRUST",
            title: "Explicit Free Application Statement",
            description: "States that official applications never require a processing fee.",
            scoreContribution: 0,
        },
    ];
    const excelScamFlags = [
        {
            id: "SUSPICIOUS_TLD",
            category: "DOMAIN",
            severity: "HIGH",
            status: "SUSPICIOUS",
            title: "High-Risk Domain Extension (.xyz)",
            description: "Top-level domain frequently associated with disposable scam sites.",
            scoreContribution: 15,
        },
        {
            id: "UNVERIFIED_DOMAIN",
            category: "DOMAIN",
            severity: "MEDIUM",
            status: "SUSPICIOUS",
            title: "Recently Registered Domain",
            description: "Domain is newly created and unlinked from institutional registries.",
            scoreContribution: 10,
        },
        {
            id: "FEE_DEMAND",
            category: "PAYMENT",
            severity: "CRITICAL",
            status: "SUSPICIOUS",
            title: "Processing Fee Demand",
            description: "Demands an advance $75 non-refundable processing fee.",
            scoreContribution: 15,
        },
        {
            id: "WESTERN_UNION",
            category: "PAYMENT",
            severity: "CRITICAL",
            status: "SUSPICIOUS",
            title: "Untraceable Wire Demand",
            description: "Requests payment via Western Union, a common advance-fee fraud channel.",
            scoreContribution: 10,
        },
        {
            id: "UNVERIFIED_ORG",
            category: "FAKE_ORG",
            severity: "HIGH",
            status: "SUSPICIOUS",
            title: "Unverified Organization",
            description: "Claimed funding board is absent from accredited scholarship registries.",
            scoreContribution: 15,
        },
        {
            id: "GUARANTEED_AWARD",
            category: "LANGUAGE",
            severity: "HIGH",
            status: "SUSPICIOUS",
            title: "Unrealistic 100% Guarantee",
            description: "Promises 100% guaranteed approval to all international applicants.",
            scoreContribution: 15,
        },
        {
            id: "FALSE_URGENCY",
            category: "LANGUAGE",
            severity: "HIGH",
            status: "SUSPICIOUS",
            title: "Artificial Deadline Pressure",
            description: "Uses manipulative countdown urgency ('expires tonight', '5 spots remaining').",
            scoreContribution: 12,
        },
    ];
    const cloneScamFlags = [
        {
            id: "BRAND_HIJACKING",
            category: "DOMAIN",
            severity: "CRITICAL",
            status: "SUSPICIOUS",
            title: "Brand Impersonation",
            description: "Embeds brand 'fulbright' in an unauthorized .xyz domain.",
            scoreContribution: 25,
        },
        {
            id: "WHATSAPP_PAYMENT",
            category: "PAYMENT",
            severity: "CRITICAL",
            status: "SUSPICIOUS",
            title: "WhatsApp Direct Payment",
            description: "Directs applicant to a private WhatsApp number to pay a priority fee.",
            scoreContribution: 25,
        },
        {
            id: "ORG_DOMAIN_MISMATCH",
            category: "FAKE_ORG",
            severity: "CRITICAL",
            status: "SUSPICIOUS",
            title: "Organization Domain Mismatch",
            description: "Claims Fulbright affiliation while hosted on an unrelated domain.",
            scoreContribution: 15,
        },
        {
            id: "COPIED_CONTENT",
            category: "CONTENT",
            severity: "CRITICAL",
            status: "SUSPICIOUS",
            title: "Plagiarized Official Text",
            description: "High similarity to official Fulbright description on an unauthorized domain.",
            scoreContribution: 15,
        },
        {
            id: "FAST_TRACK_LURE",
            category: "LANGUAGE",
            severity: "HIGH",
            status: "SUSPICIOUS",
            title: "Unrealistic Fast-Track Scheme",
            description: "Claims expedited fast-track clearance bypassing official vetting.",
            scoreContribution: 16,
        },
    ];
    const cheveningFlags = [
        {
            id: "OFFICIAL_DOMAIN_VERIFIED",
            category: "DOMAIN",
            severity: "LOW",
            status: "TRUST",
            title: "Verified Official Domain",
            description: "Domain matches official UK FCDO Chevening registry.",
            scoreContribution: 0,
        },
        {
            id: "EXPLICIT_FREE_APPLICATION",
            category: "PAYMENT",
            severity: "LOW",
            status: "TRUST",
            title: "Explicit Free Application Statement",
            description: "States clearly that the application process is free.",
            scoreContribution: 0,
        },
    ];
    const communityGrantFlags = [
        {
            id: "UNVERIFIED_DOMAIN",
            category: "DOMAIN",
            severity: "MEDIUM",
            status: "SUSPICIOUS",
            title: "Unverified Domain",
            description: "Private domain not linked to an accredited educational registry.",
            scoreContribution: 15,
        },
        {
            id: "UNKNOWN_ENTITY",
            category: "FAKE_ORG",
            severity: "MEDIUM",
            status: "SUSPICIOUS",
            title: "Unregistered Entity",
            description: "No accredited institutional identifier or registration verified.",
            scoreContribution: 15,
        },
        {
            id: "LIMITED_ORG_CONTACT",
            category: "LANGUAGE",
            severity: "MEDIUM",
            status: "SUSPICIOUS",
            title: "Limited Verification Details",
            description: "Lacks direct consular or university financial aid verification links.",
            scoreContribution: 8,
        },
    ];
    const pastScans = [
        {
            url: "https://foreign.fulbrightonline.org",
            domain: "fulbrightonline.org",
            title: "Fulbright Foreign Student Program",
            targetOrg: "U.S. Department of State",
            rawText: "The Fulbright Foreign Student Program enables graduate students, young professionals and artists from abroad to study and conduct research in the United States. Applications are managed through binational Fulbright Commissions/Foundations or U.S. Embassies. Official applications never require any processing fee or payment.",
            riskScore: 0,
            verdict: classifyRiskLevel(0),
            confidence: "SUBSTANTIAL",
            summary: "This scholarship listing matches the verified registry with zero payment or credential red flags.",
            topReasons: JSON.stringify([
                "Domain matches officially verified academic exchange registry.",
                "Zero payment, fee, or financial transfer demands detected.",
                "Transparent application process managed through accredited embassies."
            ]),
            analyzerResults: JSON.stringify({
                domain: {
                    analyzerName: "Domain Analyzer",
                    rawScore: 0,
                    score: 0,
                    maxContribution: MAX_CONTRIBUTIONS.domain,
                    scoreContribution: 0,
                    flags: [fulbrightFlags[0]],
                    evidence: ["Matched verified domain fulbrightonline.org"],
                },
                payment: {
                    analyzerName: "Payment Demand Analyzer",
                    rawScore: 0,
                    score: 0,
                    maxContribution: MAX_CONTRIBUTIONS.payment,
                    scoreContribution: 0,
                    flags: [fulbrightFlags[1]],
                    evidence: ["Explicitly states no application or processing fee"],
                },
                fakeOrg: {
                    analyzerName: "Organization Verification",
                    rawScore: 0,
                    score: 0,
                    maxContribution: MAX_CONTRIBUTIONS.fakeOrg,
                    scoreContribution: 0,
                    flags: [],
                    evidence: ["U.S. Department of State institutional match"],
                },
                content: {
                    analyzerName: "Copied Content Analyzer",
                    rawScore: 0,
                    score: 0,
                    maxContribution: MAX_CONTRIBUTIONS.content,
                    scoreContribution: 0,
                    flags: [],
                    evidence: ["Hosted directly on verified source domain"],
                },
                language: {
                    analyzerName: "Suspicious Language Analyzer",
                    rawScore: 0,
                    score: 0,
                    maxContribution: MAX_CONTRIBUTIONS.language,
                    scoreContribution: 0,
                    flags: [],
                    evidence: [],
                },
            }),
            flags: JSON.stringify(fulbrightFlags),
            metadata: JSON.stringify({
                sslStatus: "AVAILABLE",
                domainAgeDays: 8760,
                contactEmails: ["fulbright@state.gov"],
                orgVerification: "VERIFIED",
                textLength: 310,
                hasUrl: true,
                categorySum: 0,
                scoreOverride: null,
            }),
            createdAt: new Date(Date.now() - 1000 * 60 * 60 * 48),
        },
        {
            url: "https://academic-grant-portal.xyz/apply-now",
            domain: "academic-grant-portal.xyz",
            title: "Global Academic Excellence Grant - Guaranteed $15,000",
            targetOrg: "International Youth Funding Board",
            rawText: "Congratulations! You have been pre-selected for the 2025 Global Academic Excellence Grant worth $15,000. 100% guaranteed approval for all international applicants! A one-time non-refundable document processing fee of $75 must be submitted via Western Union. Only 5 spots remaining! Deadline expires tonight!",
            riskScore: 92,
            verdict: classifyRiskLevel(92),
            confidence: "SUBSTANTIAL",
            summary: "Severe scam indicators detected: advance-fee demand, artificial urgency, untraceable Western Union transfer request, and high-risk .xyz TLD.",
            topReasons: JSON.stringify([
                "Demands an advance application/processing fee of $75.",
                "Requires untraceable money transfer via Western Union.",
                "Fabricates false urgency and unrealistic 100% approval guarantees."
            ]),
            analyzerResults: JSON.stringify({
                domain: {
                    analyzerName: "Domain Analyzer",
                    rawScore: 30,
                    score: 30,
                    maxContribution: MAX_CONTRIBUTIONS.domain,
                    scoreContribution: 25,
                    flags: excelScamFlags.filter((f) => f.category === "DOMAIN"),
                    evidence: ["High-risk TLD .xyz detected", "Domain age under 60 days"],
                },
                payment: {
                    analyzerName: "Payment Demand Analyzer",
                    rawScore: 70,
                    score: 70,
                    maxContribution: MAX_CONTRIBUTIONS.payment,
                    scoreContribution: 25,
                    flags: excelScamFlags.filter((f) => f.category === "PAYMENT"),
                    evidence: ["processing fee of $75", "via Western Union"],
                },
                fakeOrg: {
                    analyzerName: "Organization Verification",
                    rawScore: 20,
                    score: 20,
                    maxContribution: MAX_CONTRIBUTIONS.fakeOrg,
                    scoreContribution: 15,
                    flags: excelScamFlags.filter((f) => f.category === "FAKE_ORG"),
                    evidence: ["International Youth Funding Board not found in registry"],
                },
                content: {
                    analyzerName: "Copied Content Analyzer",
                    rawScore: 0,
                    score: 0,
                    maxContribution: MAX_CONTRIBUTIONS.content,
                    scoreContribution: 0,
                    flags: [],
                    evidence: [],
                },
                language: {
                    analyzerName: "Suspicious Language Analyzer",
                    rawScore: 30,
                    score: 30,
                    maxContribution: MAX_CONTRIBUTIONS.language,
                    scoreContribution: 27,
                    flags: excelScamFlags.filter((f) => f.category === "LANGUAGE"),
                    evidence: ["100% guaranteed approval", "Deadline expires tonight!"],
                },
            }),
            flags: JSON.stringify(excelScamFlags),
            metadata: JSON.stringify({
                sslStatus: "AVAILABLE",
                domainAgeDays: 36,
                contactEmails: [],
                orgVerification: "MISMATCH_DETECTED",
                textLength: 318,
                hasUrl: true,
                categorySum: 92,
                scoreOverride: null,
            }),
            createdAt: new Date(Date.now() - 1000 * 60 * 60 * 24),
        },
        {
            url: "https://fulbright-grants.xyz/visa-fast-track",
            domain: "fulbright-grants.xyz",
            title: "Fulbright Fast-Track Visa & Fellowship Portal",
            targetOrg: "Fulbright Foreign Student Program",
            rawText: "The Fulbright Foreign Student Program enables graduate students, young professionals and artists from abroad to study and conduct research in the United States. Special expedited fast-track entry is now open. Contact our regional processing officer directly on WhatsApp at +234-802-991-8822 to pay the $150 priority clearance charge.",
            riskScore: 96,
            verdict: classifyRiskLevel(96),
            confidence: "SUBSTANTIAL",
            summary: "Critical brand impersonation indicators: copies official Fulbright text and solicits WhatsApp priority fee payment.",
            topReasons: JSON.stringify([
                "Typosquatting/brand hijacking of official Fulbright program name.",
                "Demands off-platform payment via personal WhatsApp phone number.",
                "Plagiarized descriptive text on an unauthorized, untrusted domain."
            ]),
            analyzerResults: JSON.stringify({
                domain: {
                    analyzerName: "Domain Analyzer",
                    rawScore: 50,
                    score: 50,
                    maxContribution: MAX_CONTRIBUTIONS.domain,
                    scoreContribution: 25,
                    flags: cloneScamFlags.filter((f) => f.category === "DOMAIN"),
                    evidence: ["Impersonates protected brand 'fulbright' on fulbright-grants.xyz"],
                },
                payment: {
                    analyzerName: "Payment Demand Analyzer",
                    rawScore: 50,
                    score: 50,
                    maxContribution: MAX_CONTRIBUTIONS.payment,
                    scoreContribution: 25,
                    flags: cloneScamFlags.filter((f) => f.category === "PAYMENT"),
                    evidence: ["WhatsApp payment demand for $150 priority clearance charge"],
                },
                fakeOrg: {
                    analyzerName: "Organization Verification",
                    rawScore: 50,
                    score: 50,
                    maxContribution: MAX_CONTRIBUTIONS.fakeOrg,
                    scoreContribution: 15,
                    flags: cloneScamFlags.filter((f) => f.category === "FAKE_ORG"),
                    evidence: ["Claims Fulbright while hosted on unauthorized .xyz domain"],
                },
                content: {
                    analyzerName: "Copied Content Analyzer",
                    rawScore: 50,
                    score: 50,
                    maxContribution: MAX_CONTRIBUTIONS.content,
                    scoreContribution: 15,
                    flags: cloneScamFlags.filter((f) => f.category === "CONTENT"),
                    evidence: ["Matched official Fulbright Program description on unauthorized domain"],
                },
                language: {
                    analyzerName: "Suspicious Language Analyzer",
                    rawScore: 20,
                    score: 20,
                    maxContribution: MAX_CONTRIBUTIONS.language,
                    scoreContribution: 16,
                    flags: cloneScamFlags.filter((f) => f.category === "LANGUAGE"),
                    evidence: ["Special expedited fast-track entry"],
                },
            }),
            flags: JSON.stringify(cloneScamFlags),
            metadata: JSON.stringify({
                sslStatus: "AVAILABLE",
                domainAgeDays: 18,
                contactEmails: [],
                orgVerification: "MISMATCH_DETECTED",
                textLength: 332,
                hasUrl: true,
                categorySum: 96,
                scoreOverride: null,
            }),
            createdAt: new Date(Date.now() - 1000 * 60 * 60 * 12),
        },
        {
            url: "https://www.chevening.org",
            domain: "chevening.org",
            title: "Chevening Scholarships | Official Portal",
            targetOrg: "UK Foreign, Commonwealth and Development Office",
            rawText: "Chevening is the UK Government's global scholarship programme, funded by the Foreign, Commonwealth and Development Office and partner organisations. It offers fully-funded master's degrees for individuals with demonstrable leadership potential. The application process is free and exclusively submitted online via chevening.org.",
            riskScore: 0,
            verdict: classifyRiskLevel(0),
            confidence: "SUBSTANTIAL",
            summary: "Authentic official UK Government Chevening Scholarship portal. Verified.",
            topReasons: JSON.stringify([
                "Verified official .org domain for UK FCDO Chevening program.",
                "Explicitly states that applications are completely free.",
                "Established institutional domain with long-standing public history."
            ]),
            analyzerResults: JSON.stringify({
                domain: {
                    analyzerName: "Domain Analyzer",
                    rawScore: 0,
                    score: 0,
                    maxContribution: MAX_CONTRIBUTIONS.domain,
                    scoreContribution: 0,
                    flags: [cheveningFlags[0]],
                    evidence: ["Matched verified domain chevening.org"],
                },
                payment: {
                    analyzerName: "Payment Demand Analyzer",
                    rawScore: 0,
                    score: 0,
                    maxContribution: MAX_CONTRIBUTIONS.payment,
                    scoreContribution: 0,
                    flags: [cheveningFlags[1]],
                    evidence: ["Application process is explicitly stated as free"],
                },
                fakeOrg: {
                    analyzerName: "Organization Verification",
                    rawScore: 0,
                    score: 0,
                    maxContribution: MAX_CONTRIBUTIONS.fakeOrg,
                    scoreContribution: 0,
                    flags: [],
                    evidence: ["UK FCDO institutional match"],
                },
                content: {
                    analyzerName: "Copied Content Analyzer",
                    rawScore: 0,
                    score: 0,
                    maxContribution: MAX_CONTRIBUTIONS.content,
                    scoreContribution: 0,
                    flags: [],
                    evidence: [],
                },
                language: {
                    analyzerName: "Suspicious Language Analyzer",
                    rawScore: 0,
                    score: 0,
                    maxContribution: MAX_CONTRIBUTIONS.language,
                    scoreContribution: 0,
                    flags: [],
                    evidence: [],
                },
            }),
            flags: JSON.stringify(cheveningFlags),
            metadata: JSON.stringify({
                sslStatus: "AVAILABLE",
                domainAgeDays: 8030,
                contactEmails: ["info@chevening.org"],
                orgVerification: "VERIFIED",
                textLength: 326,
                hasUrl: true,
                categorySum: 0,
                scoreOverride: null,
            }),
            createdAt: new Date(Date.now() - 1000 * 60 * 60 * 6),
        },
        {
            url: "https://community-youth-grant.net/apply",
            domain: "community-youth-grant.net",
            title: "Regional Youth Leadership Study Bursary",
            targetOrg: "Community Development Trust",
            rawText: "The Regional Youth Leadership Study Bursary supports undergraduate students with a $2,500 contribution to books and living supplies. Applicants must submit an academic recommendation and high school transcript. Incomplete submissions cannot be processed.",
            riskScore: 38,
            verdict: classifyRiskLevel(38),
            confidence: "PARTIAL",
            summary: "Moderate flags detected: unverified private domain and lack of verifiable institutional accreditation.",
            topReasons: JSON.stringify([
                "Organization is not in the verified international registry.",
                "No official institutional physical address or accreditation provided.",
                "Contact details could not be independently corroborated."
            ]),
            analyzerResults: JSON.stringify({
                domain: {
                    analyzerName: "Domain Analyzer",
                    rawScore: 15,
                    score: 15,
                    maxContribution: MAX_CONTRIBUTIONS.domain,
                    scoreContribution: 15,
                    flags: communityGrantFlags.filter((f) => f.category === "DOMAIN"),
                    evidence: ["Private .net domain not found in accredited academic registries"],
                },
                payment: {
                    analyzerName: "Payment Demand Analyzer",
                    rawScore: 0,
                    score: 0,
                    maxContribution: MAX_CONTRIBUTIONS.payment,
                    scoreContribution: 0,
                    flags: [],
                    evidence: [],
                },
                fakeOrg: {
                    analyzerName: "Organization Verification",
                    rawScore: 15,
                    score: 15,
                    maxContribution: MAX_CONTRIBUTIONS.fakeOrg,
                    scoreContribution: 15,
                    flags: communityGrantFlags.filter((f) => f.category === "FAKE_ORG"),
                    evidence: ["Community Development Trust not found in accredited registry"],
                },
                content: {
                    analyzerName: "Copied Content Analyzer",
                    rawScore: 0,
                    score: 0,
                    maxContribution: MAX_CONTRIBUTIONS.content,
                    scoreContribution: 0,
                    flags: [],
                    evidence: [],
                },
                language: {
                    analyzerName: "Suspicious Language Analyzer",
                    rawScore: 8,
                    score: 8,
                    maxContribution: MAX_CONTRIBUTIONS.language,
                    scoreContribution: 8,
                    flags: communityGrantFlags.filter((f) => f.category === "LANGUAGE"),
                    evidence: ["Incomplete verification metadata"],
                },
            }),
            flags: JSON.stringify(communityGrantFlags),
            metadata: JSON.stringify({
                sslStatus: "AVAILABLE",
                domainAgeDays: 438,
                contactEmails: ["contact@community-youth-grant.net"],
                orgVerification: "UNVERIFIED",
                textLength: 256,
                hasUrl: true,
                categorySum: 38,
                scoreOverride: null,
            }),
            createdAt: new Date(Date.now() - 1000 * 60 * 60 * 2),
        }
    ];
    for (const scan of pastScans) {
        await prisma.scanReport.create({
            data: scan,
        });
    }
    // 5. Seed Initial Platform Users
    console.log("Seeding platform users...");
    await prisma.session.deleteMany({});
    await prisma.user.deleteMany({});
    const adminPasswordHash = await hashPassword(adminPassword);
    const auditorPasswordHash = await hashPassword(auditorPassword);
    const studentPasswordHash = await hashPassword(studentPassword);
    await prisma.user.create({
        data: {
            email: "admin@scholarshield.org",
            name: "Security Lead",
            passwordHash: adminPasswordHash,
            role: "ADMIN",
        },
    });
    await prisma.user.create({
        data: {
            email: "auditor@scholarshield.org",
            name: "Senior QA Auditor",
            passwordHash: auditorPasswordHash,
            role: "AUDITOR",
        },
    });
    await prisma.user.create({
        data: {
            email: "student@scholarshield.org",
            name: "Academic Applicant",
            passwordHash: studentPasswordHash,
            role: "USER",
        },
    });
    console.log("✅ Seeding completed successfully!");
}
main()
    .catch((e) => {
    console.error("❌ Seed failed:", e);
    process.exit(1);
})
    .finally(async () => {
    await prisma.$disconnect();
});
