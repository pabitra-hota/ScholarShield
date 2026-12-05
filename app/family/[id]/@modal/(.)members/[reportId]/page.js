import { notFound } from "next/navigation";
import { getPublicMaskedMemberSummary } from "@/lib/dna/family";
import { FamilyModal } from "@/components/family-modal";
import { MaskedMemberSummary } from "@/components/masked-member-summary";

export default async function InterceptedMemberModal({ params }) {
    const { id, reportId } = await params;
    const member = await getPublicMaskedMemberSummary(id, reportId);
    if (!member) {
        notFound();
    }
    return (
        <FamilyModal>
            <MaskedMemberSummary member={member} isModal/>
        </FamilyModal>
    );
}
