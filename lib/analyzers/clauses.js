/**
 * Splits listing text into independent clauses so negations or cautionary
 * warnings in one clause do not suppress a scam demand in another clause.
 * Splits on sentence punctuation (including Devanagari/Odia danda), newlines,
 * "but", "however", and commas/colons right before payment or credential verbs.
 */
export function splitIntoClauses(text) {
    if (!text || typeof text !== "string")
        return [];
    const boundary = /(?<!\brs)\.(?=\s|$)|[!?;।\n]+|\bbut\b|\bhowever\b|[,:](?=\s*(?:please\s+)?(?:pay|send|deposit|transfer|wire|remit|submit|share|provide|enter|verify)\b)/i;
    return text.split(boundary).map((clause) => clause.trim()).filter(Boolean);
}
