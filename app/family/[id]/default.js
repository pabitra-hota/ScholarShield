import { notFound } from "next/navigation";
import { getPublicApprovedFamilyById } from "@/lib/dna/family";
import { FamilyView } from "@/components/family-view";

export default async function FamilyDetailDefault({ params }) {
    const { id } = await params;
    const family = await getPublicApprovedFamilyById(id);
    if (!family) {
        notFound();
    }
    return <FamilyView family={family}/>;
}
