-- AlterTable
ALTER TABLE "ScanReport" ADD COLUMN     "dnaMatchInfo" TEXT,
ADD COLUMN     "scamFamilyId" TEXT;

-- CreateTable
CREATE TABLE "ScamFamily" (
    "id" TEXT NOT NULL,
    "slug" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'PENDING',
    "summary" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ScamFamily_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Identifier" (
    "id" TEXT NOT NULL,
    "type" TEXT NOT NULL,
    "value" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Identifier_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ScanIdentifier" (
    "id" TEXT NOT NULL,
    "scanReportId" TEXT NOT NULL,
    "identifierId" TEXT NOT NULL,
    "rawMatch" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ScanIdentifier_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "ScamFamily_slug_key" ON "ScamFamily"("slug");

-- CreateIndex
CREATE INDEX "ScamFamily_status_idx" ON "ScamFamily"("status");

-- CreateIndex
CREATE INDEX "ScamFamily_slug_idx" ON "ScamFamily"("slug");

-- CreateIndex
CREATE INDEX "Identifier_type_idx" ON "Identifier"("type");

-- CreateIndex
CREATE INDEX "Identifier_value_idx" ON "Identifier"("value");

-- CreateIndex
CREATE UNIQUE INDEX "Identifier_type_value_key" ON "Identifier"("type", "value");

-- CreateIndex
CREATE INDEX "ScanIdentifier_identifierId_idx" ON "ScanIdentifier"("identifierId");

-- CreateIndex
CREATE INDEX "ScanIdentifier_scanReportId_idx" ON "ScanIdentifier"("scanReportId");

-- CreateIndex
CREATE UNIQUE INDEX "ScanIdentifier_scanReportId_identifierId_key" ON "ScanIdentifier"("scanReportId", "identifierId");

-- CreateIndex
CREATE INDEX "ScanReport_scamFamilyId_idx" ON "ScanReport"("scamFamilyId");

-- AddForeignKey
ALTER TABLE "ScanReport" ADD CONSTRAINT "ScanReport_scamFamilyId_fkey" FOREIGN KEY ("scamFamilyId") REFERENCES "ScamFamily"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScanIdentifier" ADD CONSTRAINT "ScanIdentifier_scanReportId_fkey" FOREIGN KEY ("scanReportId") REFERENCES "ScanReport"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScanIdentifier" ADD CONSTRAINT "ScanIdentifier_identifierId_fkey" FOREIGN KEY ("identifierId") REFERENCES "Identifier"("id") ON DELETE CASCADE ON UPDATE CASCADE;
