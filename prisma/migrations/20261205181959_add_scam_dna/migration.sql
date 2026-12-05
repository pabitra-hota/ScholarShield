-- CreateTable
CREATE TABLE "ScamFamily" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "title" TEXT NOT NULL,
    "links" TEXT NOT NULL DEFAULT '[]',
    "meTooCount" INTEGER NOT NULL DEFAULT 0,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);

-- CreateTable
CREATE TABLE "Identifier" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "type" TEXT NOT NULL,
    "value" TEXT NOT NULL,
    "maskedValue" TEXT NOT NULL,
    "scanReportId" TEXT NOT NULL,
    "familyId" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "Identifier_scanReportId_fkey" FOREIGN KEY ("scanReportId") REFERENCES "ScanReport" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "Identifier_familyId_fkey" FOREIGN KEY ("familyId") REFERENCES "ScamFamily" ("id") ON DELETE SET NULL ON UPDATE CASCADE
);

-- RedefineTables
PRAGMA defer_foreign_keys=ON;
PRAGMA foreign_keys=OFF;
CREATE TABLE "new_ScanReport" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "url" TEXT,
    "domain" TEXT,
    "title" TEXT,
    "targetOrg" TEXT,
    "rawText" TEXT NOT NULL,
    "riskScore" INTEGER NOT NULL,
    "verdict" TEXT NOT NULL,
    "confidence" TEXT NOT NULL,
    "summary" TEXT NOT NULL,
    "topReasons" TEXT NOT NULL,
    "analyzerResults" TEXT NOT NULL,
    "flags" TEXT NOT NULL,
    "metadata" TEXT,
    "familyId" TEXT,
    "familyReason" TEXT,
    "contentHash" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL,
    CONSTRAINT "ScanReport_familyId_fkey" FOREIGN KEY ("familyId") REFERENCES "ScamFamily" ("id") ON DELETE SET NULL ON UPDATE CASCADE
);
INSERT INTO "new_ScanReport" ("analyzerResults", "confidence", "createdAt", "domain", "flags", "id", "metadata", "rawText", "riskScore", "summary", "targetOrg", "title", "topReasons", "updatedAt", "url", "verdict") SELECT "analyzerResults", "confidence", "createdAt", "domain", "flags", "id", "metadata", "rawText", "riskScore", "summary", "targetOrg", "title", "topReasons", "updatedAt", "url", "verdict" FROM "ScanReport";
DROP TABLE "ScanReport";
ALTER TABLE "new_ScanReport" RENAME TO "ScanReport";
CREATE INDEX "ScanReport_domain_idx" ON "ScanReport"("domain");
CREATE INDEX "ScanReport_riskScore_idx" ON "ScanReport"("riskScore");
CREATE INDEX "ScanReport_createdAt_idx" ON "ScanReport"("createdAt");
CREATE INDEX "ScanReport_familyId_idx" ON "ScanReport"("familyId");
CREATE INDEX "ScanReport_contentHash_idx" ON "ScanReport"("contentHash");
PRAGMA foreign_keys=ON;
PRAGMA defer_foreign_keys=OFF;

-- CreateIndex
CREATE INDEX "Identifier_type_value_idx" ON "Identifier"("type", "value");

-- CreateIndex
CREATE INDEX "Identifier_familyId_idx" ON "Identifier"("familyId");

-- CreateIndex
CREATE UNIQUE INDEX "Identifier_scanReportId_type_value_key" ON "Identifier"("scanReportId", "type", "value");
