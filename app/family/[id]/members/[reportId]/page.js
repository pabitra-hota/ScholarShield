import { notFound } from "next/navigation";
import { getPublicMaskedMemberSummary } from "@/lib/dna/family";
import { MaskedMemberSummary } from "@/components/masked-member-summary";

export const revalidate = 60;

export default async function FamilyMemberPage({ params }) {
    const { id, reportId } = await params;
    const member = await getPublicMaskedMemberSummary(id, reportId);
    if (!member) {
        notFound();
    }
    return (
        <div className="rounded-3xl border border-border bg-card p-6 sm:p-8 shadow-sm">
            <MaskedMemberSummary member={member}/>
        </div>
    );
}
