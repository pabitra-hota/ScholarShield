import { notFound } from "next/navigation";
import { getApprovedFamilyIds, getPublicApprovedFamilyById } from "@/lib/dna/family";
import { FamilyView } from "@/components/family-view";

export const revalidate = 60;

export async function generateStaticParams() {
    return getApprovedFamilyIds();
}

export async function generateMetadata({ params }) {
    const { id } = await params;
    const family = await getPublicApprovedFamilyById(id);
    if (!family) {
        return { title: "Campaign Not Found — ScholarShield" };
    }
    return {
        title: `${family.title} — Scam DNA Cluster | ScholarShield`,
        description: `Approved reported campaign cluster with ${family.memberCount} linked scholarship listings.`,
    };
}

export default async function FamilyDetailPage({ params }) {
    const { id } = await params;
    const family = await getPublicApprovedFamilyById(id);
    if (!family) {
        notFound();
    }
    return <FamilyView family={family}/>;
}
